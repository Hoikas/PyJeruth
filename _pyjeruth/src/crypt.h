//    PyJeruth
//    Copyright (C) 2026  Adam 'Hoikas' Johnson <AdamJohnso AT gmail DOT com>
//
//    This program is free software: you can redistribute it and/or modify
//    it under the terms of the GNU Affero General Public License as published by
//    the Free Software Foundation, either version 3 of the License, or
//    (at your option) any later version.
//
//    This program is distributed in the hope that it will be useful,
//    but WITHOUT ANY WARRANTY; without even the implied warranty of
//    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
//    GNU Affero General Public License for more details.
//
//    You should have received a copy of the GNU Affero General Public License
//    along with this program.  If not, see <http://www.gnu.org/licenses/>.

#ifndef __PYJERUTH_CRYPT_H
#define __PYJERUTH_CRYPT_H

#include <array>
#include <cstdint>

namespace nanobind
{
    class bytes;
}

namespace pyjeruth
{
    class arc4
    {
        uint8_t m_state[256];
        uint8_t m_x, m_y;

    public:
        arc4() = delete;
        arc4(const arc4&) = delete;
        arc4(arc4&&) = delete;
        arc4(nanobind::bytes key);

        nanobind::bytes transform(nanobind::bytes data);
    };

    std::array<uint32_t, 5> sha0(nanobind::bytes data);
    std::array<uint32_t, 5> sha1(nanobind::bytes data);
}

#endif // __PYJERUTH_CRYPT_H
