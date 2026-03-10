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

from typing import *

class _CryptNetStreamReader(Protocol):
    async def read(self, n: int) -> bytes: ...
    async def readexactly(self, n: int) -> bytes: ...


class _CryptNetStreamWriter(Protocol):
    def close(self) -> None: ...
    async def drain(self): ...
    def get_extra_info(self, name, default=None): ...
    def write(self, data: bytes): ...


class CryptProvider(Protocol):
    def transform(self, data: bytes) -> bytes: ...


class CryptReader:
    def __init__(self, reader: _CryptNetStreamReader, crypt: CryptProvider):
        self._reader = reader
        self._crypt = crypt

    async def read(self, n: int = -1) -> bytes:
        return self._crypt.transform(await self._reader.read(n))

    async def readexactly(self, n: int) -> bytes:
        return self._crypt.transform(await self._reader.readexactly(n))


class CryptWriter:
    def __init__(self, writer: _CryptNetStreamWriter, crypt: CryptProvider):
        self._writer = writer
        self._crypt = crypt

    def close(self) -> None:
        self._writer.close()

    async def drain(self) -> None:
        await self._writer.drain()

    def get_extra_info(self, name, default=None):
        return self._writer.get_extra_info(name, default)

    def write(self, data: bytes):
        self._writer.write(self._crypt.transform(data))
