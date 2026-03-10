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

from dataclasses import dataclass
import enum
from typing import *
from uuid import UUID

from pyjeruth.moul.protocol import fields as net_fields

class ConnectionType(enum.IntEnum):
    AUTH = 10
    FILE = 16
    GATE_KEEPER = 22


class DiffieHellmanG(enum.IntEnum):
    AUTH = 41
    GAME = 73
    GATE_KEEPER = 4


@dataclass(kw_only=True)
class Cli2SrvConnectHeader(net_fields.NetMsg):
    connection_type: ConnectionType = net_fields.integer(size=1)
    message_size: int = net_fields.msg_size(size=2)
    build_id: int = net_fields.integer(size=4)
    build_type: int = net_fields.integer(size=4)
    branch_id: int = net_fields.integer(size=4)
    uuid: UUID = net_fields.uuid()


class EncryptionMsgType(enum.IntEnum):
    @staticmethod
    def _generate_next_value_(name: str, start: int, count: int, last_values: list[int]) -> int:
        if last_values:
            return last_values[-1] + 1
        return count

    Connect = enum.auto()
    EncryptRC4 = enum.auto()
    Error = enum.auto()


@dataclass
class NetCliHeader(net_fields.NetMsg):
    msg_id: EncryptionMsgType = net_fields.msg_id(size=1)
    msg_size: int = net_fields.msg_size(size=1)


@dataclass(kw_only=True)
class Cli2SrvEncryptConnect(NetCliHeader):
    msg_type: ClassVar[EncryptionMsgType] = EncryptionMsgType.Connect
    y_data: bytes = net_fields.fixed_buffer(size=64)  # TODO: decrypted connections will send zero bytes here


@dataclass(kw_only=True)
class Srv2CliEncryptRC4(NetCliHeader):
    msg_type: ClassVar[EncryptionMsgType] = EncryptionMsgType.EncryptRC4
    server_seed: bytes = net_fields.fixed_buffer(size=7)  # TODO: decrypted connections will send zero bytes here
