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

import asyncio
from ipaddress import IPv4Address
import logging
import time
from typing import *
from uuid import UUID

from pyjeruth.moul.netcli import NetSession, Product, NetKeys, messagehandler
from pyjeruth.moul.protocol import NetMsg
from pyjeruth.moul.protocol.cli2auth import *
from pyjeruth.moul.protocol.cli2srv import *
from pyjeruth.moul.protocol.auth2cli import *

class AuthCli(NetSession[Cli2AuthMsg, Auth2CliMsg]):
    def __init__(self, logger: Optional[logging.Logger] = None):
        super().__init__(
            Auth2CliMsg,
            encrypted=True,
            type=ConnectionType.AUTH,
            logger=logger
        )

        self._server_addr: Optional[IPv4Address] = None
        self._token: UUID = UUID(int=0)
        self._server_challenge: Optional[asyncio.Future[int]] = None

    async def connect(
        self,
        host: IPv4Address | str,
        *,
        port: int = 14617,
        product: Optional[Product] = None,
        keys: Optional[NetKeys] = None
    ) -> None:
        await super().connect(host, port=port, product=product, keys=keys)

        if product is None:
            product = Product()

        self._server_challenge = asyncio.get_running_loop().create_future()
        await self.send_message(AuthClientRegisterRequest(build_id=product.build_id))
        await self._server_challenge

    def _connection_reset(self) -> None:
        super()._connection_reset()
        if register_trans := self._server_challenge:
            register_trans.cancel()

    @messagehandler(AuthServerAddr)
    def _handle_server_addr(self, msg: AuthServerAddr) -> None:
        self._server_addr = msg.server_address
        self._token = msg.token

    @messagehandler(AuthClientRegisterReply)
    def _handle_client_register(self, msg: AuthClientRegisterReply) -> None:
        assert self._server_challenge is not None
        self._server_challenge.set_result(msg.server_challenge)

    def _make_connect_packet(self) -> NetMsg:
        return Cli2AuthConnect(token=self._token)

    async def ping(self) -> int:
        ping_time = time.monotonic_ns()
        await self.send_message(
            AuthPingRequest(ping_time=(ping_time & 0xFFFFFFFF)),
            AuthPingReply
        )
        pong_time = time.monotonic_ns()

        rtt = pong_time - ping_time
        self.log.debug(f"PING? PONG! {rtt // 1_000_000}ms")
        return rtt
