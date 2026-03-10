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

class ARC4:
    def __init__(self, key: bytes | bytearray):
        state, keysize, x = bytearray(range(256)), len(key), 0
        for i in range(len(state)):
            x = (key[i % keysize] + state[i] + x) & 0xFF
            state[i], state[x] = state[x], state[i]

        self._state, self._x, self._y = state, 0, 0

    def transform(self, data: bytes) -> bytes:
        out = bytearray(data)
        for i in range(len(data)):
            self._x = (self._x + 1) & 0xFF
            self._y = (self._y + self._state[self._x]) & 0xFF
            self._state[self._x], self._state[self._y] = self._state[self._y], self._state[self._x]
            out[i] ^= self._state[(self._state[self._x] + self._state[self._y]) & 0xFF]
        return bytes(out)
