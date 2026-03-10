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

from pyjeruth.crypt.provider import CryptProvider, CryptReader, CryptWriter

try:
    from _pyjeruth import ARC4  # type: ignore
except ImportError:
    from pyjeruth.crypt.rc4 import ARC4

__all__ = [
    "ARC4",
    "CryptProvider",
    "CryptReader",
    "CryptWriter",
]
