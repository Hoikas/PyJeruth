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

from base64 import b64decode
from dataclasses import dataclass, field, InitVar

import pytest

from pyjeruth.moul import AuthCli, NetKeys

@dataclass
class ConnectionInfo:
    host: str
    port: int
    keys: NetKeys = field(init=False)
    n: InitVar[str] = field(kw_only=True)
    x: InitVar[str] = field(kw_only=True)

    def __post_init__(self, n: str, x: str):
        self.keys = NetKeys(
            x=int.from_bytes(b64decode(x), byteorder="big"),
            n=int.from_bytes(b64decode(n), byteorder="big")
        )


@pytest.fixture
def connection_info(request):
    # TODO: Allow this to be configurable
    return ConnectionInfo(
        "184.73.198.22",
        14617,
        n="j1amo5e+ID/FhzgSEm2razSbZjhXEWEKGlTCZstbMU3kt3gMyANeR7mOw0MbRf5y7uV1Q4hhfCmRj3HrQhkXLQ==",
        x="G+nYVfMDb/q8zT1qs7uy2j91jLmesUPq72TVLlUB7OXrWyP77ponIPlZDfSPu8EFVbndJWHONlOtI8AIxh3PIQ=="
    )

@pytest.mark.asyncio
@pytest.mark.integration
async def test_auth_cli(connection_info):
    auth_cli = AuthCli()
    await auth_cli.connect(
        connection_info.host,
        port=connection_info.port,
        keys=connection_info.keys
    )
    await auth_cli.ping()
