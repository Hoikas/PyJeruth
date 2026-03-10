#    PyJeruth
#    Copyright (C) 2026  Adam 'Hoikas' Johnson <AdamJohnso AT gmail DOT com>
#
#    This program is free software: you can redistribute it and/or modify
#    it under the terms of the GNU Affero General Public License as published by
#    the Free Software Foundation, either version 3 of the License, or
#    (at your option) any later version.
#
#    This program is distributed in the hope that it will be useful,
#    but WITHOUT ANY WARRANTY; without even the implied warranty of
#    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
#    GNU Affero General Public License for more details.
#
#    You should have received a copy of the GNU Affero General Public License
#    along with this program.  If not, see <http://www.gnu.org/licenses/>.

import abc
import asyncio
from dataclasses import asdict, dataclass
from ipaddress import IPv4Address
import logging
import secrets
from typing import *
from uuid import UUID

from pyjeruth import crypt
from pyjeruth.moul.protocol import (
    Cli2SrvConnectHeader, Cli2SrvEncryptConnect, ConnectionType, DiffieHellmanG,
    NetCliHeader, NetFieldType, NetMsg, Srv2CliEncryptRC4, is_netmsg_typed
)
from pyjeruth.moul.serialization import (
    NetMsgReceiveT, NetMsgSendT, NetReader, NetWriter, read_msg, send_msg
)

_NETCLI_MSGS = {
    i.msg_type: i
    for i in NetCliHeader.__subclasses__()
}

@dataclass(frozen=True)
class Product:
    branch_id: int = 1
    build_id: int = 918
    build_type: int = 50
    uuid: UUID = UUID("ea489821-6c35-4bd0-9dae-bb17c585e680")


@dataclass(kw_only=True)
class NetKeys:
    x: int
    n: int
    g: Optional[int] = None


class NetSession[NetMsgSendT, NetMsgReceiveT](abc.ABC):
    # We would prefer to do...
    #_handler_lookup: ClassVar[dict[NetMsgReceiveT, Callable[[NetMsgReceiveT], None]]]
    # ... but type variables cannot be included in ClassVar.
    _handler_lookup: ClassVar[dict[Type[NetMsg], Callable[[NetMsg], None]]]

    def __init__(
            self,
            msg_recv_base: Type[NetMsgReceiveT],
            *,
            encrypted: bool,
            type: ConnectionType,
            logger: Optional[logging.Logger] = None
        ):
        self._curr_trans = 0
        self._transactions: dict[int, asyncio.Future] = {}
        self._reader: Optional[NetReader] = None
        self._writer: Optional[NetWriter] = None
        self._read_task: Optional[asyncio.Task] = None
        self._log = logging.LoggerAdapter(
            logger or logging.getLogger("pyjeruth"),
            extra={"peer": ""}
        )

        self._conn_type = type
        self._encrypted = encrypted
        self._message_base_cls = msg_recv_base
        self._message_lookup = {
            i.msg_type: cast(Type[NetMsgReceiveT], i)
            for i in msg_recv_base.__subclasses__()
            if is_netmsg_typed(i)
        }

    def __init_subclass__(cls) -> None:
        cls._handler_lookup = {}
        for i in cls.__dict__.values():
            if callable(i) and (msg_types := getattr(i, "_msg_types", None)):
                for j in msg_types:
                    cls._handler_lookup[j] = cast(Callable[[NetMsg], None], i)

    async def connect(
        self,
        host: IPv4Address | str,
        *,
        port: int = 14617,
        product: Optional[Product] = None,
        keys: Optional[NetKeys] = None
    ) -> None:
        self._log.info(f"Connecting to {host}/{port}...")
        self._reader, self._writer = await asyncio.open_connection(str(host), port)
        self._log.extra["peer"] = (  # type: ignore
            f' {"/".join((str(i) for i in self._writer.get_extra_info("peername")))}'
        )

        if product is None:
            product = Product()

        connect_msgs: list[NetMsg] = [Cli2SrvConnectHeader(
            connection_type=self._conn_type,
            **asdict(product)
        )]
        if extra := self._make_connect_packet():
            connect_msgs.append(extra)
        await send_msg(
            self._writer,
            connect_msgs,
            self._log
        )
        if self._encrypted:
            await self._establish_encryption_cli2srv(keys)

        self._read_task = asyncio.create_task(self._read_loop())

    def _connection_reset(self) -> None:
        self._log.extra["peer"] = ""  # type: ignore
        if self._writer is not None:
            self._writer.close()
        if read_task := self._read_task:
            read_task.cancel()
        for trans in self._transactions.values():
            # FIXME: Should probably bubble up the exception.
            trans.cancel()
        self._transactions.clear()

    async def _establish_encryption_cli2srv(self, keys: Optional[NetKeys]) -> None:
        assert self._reader is not None
        assert self._writer is not None

        assert keys is not None, "null encryption not supported yet"
        b = secrets.randbits(512)
        g = keys.g or getattr(DiffieHellmanG, self._conn_type.name, None)
        assert g is not None, "G value must be set"

        cli_seed = pow(keys.x, b, keys.n).to_bytes(64, byteorder="little")
        srv_seed = pow(g, b, keys.n).to_bytes(64, byteorder="little")

        await send_msg(self._writer, Cli2SrvEncryptConnect(y_data=srv_seed), self._log)
        reply = await read_msg(NetCliHeader, _NETCLI_MSGS, self._reader, self._log)
        if isinstance(reply, Srv2CliEncryptRC4):
            key, cli_seed_len = bytearray(7), len(cli_seed)
            for i, x in enumerate(reply.server_seed):
                if i >= cli_seed_len:
                    key[i] = x
                else:
                    key[i] = cli_seed[i] ^ x
            self._reader = crypt.CryptReader(self._reader, crypt.ARC4(key))
            self._writer = crypt.CryptWriter(self._writer, crypt.ARC4(key))
        else:
            # TODO: error handling
            pass

    @property
    def log(self) -> logging.Logger | logging.LoggerAdapter:
        return self._log

    @abc.abstractmethod
    def _make_connect_packet(self) -> Optional[NetMsg]:
        ...

    async def _read_loop(self):
        try:
            while True:
                msg = await self.read_message()
                if handler := self._handler_lookup.get(cast(Type[NetMsg], msg.__class__)):
                    bound_handler = handler.__get__(self, type(self))
                    bound_handler(cast(NetMsg, msg))
        except:
            self._connection_reset()
            raise

    async def read_message(self) -> NetMsgReceiveT:
        assert self._reader is not None
        try:
            msg = await read_msg(
                cast(Type[NetMsg], self._message_base_cls),
                cast(Mapping[int, Type[NetMsg]], self._message_lookup),
                self._reader,
                self._log
            )
        except (EOFError, TypeError, ValueError):
            self._connection_reset()
            raise
        else:
            trans_id_field = next(msg.iter_fields_by_type(NetFieldType.TRANSACTION_ID), None)
            if trans_id_field is not None:
                trans_id = getattr(msg, trans_id_field.name)
                if transaction := self._transactions.get(trans_id):
                    self._log.debug(f"Posting {msg.__class__.__name__} for {trans_id=}")
                    transaction.set_result(msg)

            return cast(NetMsgReceiveT, msg)

    async def send_message(
        self,
        msg_send: NetMsgSendT,
        msg_recv: Optional[Type[NetMsgReceiveT]] = None
    ) -> Optional[NetMsgReceiveT]:
        assert self._writer is not None
        if not isinstance(msg_send, NetMsg):
            raise TypeError("send_message() expects a NetMsg")

        trans_id_field = next(msg_send.iter_fields_by_type(NetFieldType.TRANSACTION_ID), None)
        if trans_id_field is None and msg_recv is not None:
            raise TypeError(f"Cannot receive a response to {msg_send.__class__.__name__}")

        trans_id = None
        if trans_id_field is not None and msg_recv is not None:
            trans_id = self._next_trans_id
            setattr(msg_send, trans_id_field.name, trans_id)
            self._transactions[trans_id] = asyncio.get_running_loop().create_future()

        try:
            await send_msg(self._writer, msg_send, self._log)
        except EOFError:
            self._connection_reset()
            raise

        if trans_id is not None:
            await self._transactions[trans_id]
            self._transactions.pop(trans_id).result()

    @property
    def _next_trans_id(self) -> int:
        self._curr_trans += 1
        if self._curr_trans > 0xFFFFFFFF:
            self._curr_trans = 1
        return self._curr_trans


def messagehandler(*msg_types: Type[NetMsg]):
    def decorator(func):
        func._msg_types = msg_types
        return func

    return decorator
