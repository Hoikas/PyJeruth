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

#include <iterator>
#include <memory>
#include <nanobind/nanobind.h>
#include <utility>

#include "crypt.h"

pyjeruth::arc4::arc4(nanobind::bytes key)
    : m_x(), m_y()
{
    const size_t keysz = key.size();
    const uint8_t* keybuf = reinterpret_cast<const uint8_t*>(key.data());

    for (auto it = std::begin(m_state); it != std::end(m_state); ++it)
        *it = std::distance(std::begin(m_state), it);

    uint8_t x = 0;
    for (auto it = std::begin(m_state); it != std::end(m_state); ++it)
        x += keybuf[std::distance(std::begin(m_state), it) % keysz] + *it;
}

nanobind::bytes pyjeruth::arc4::transform(nanobind::bytes data)
{
    const size_t size = data.size();
    const uint8_t* inbuf = reinterpret_cast<const uint8_t*>(data.data());

    std::unique_ptr<uint8_t[]> heap_buffer;
    constexpr size_t kStackBufSize = 1024;
    uint8_t* outbuf;
    if (size > kStackBufSize) {
        heap_buffer = std::make_unique<uint8_t[]>(size);
        outbuf = heap_buffer.get();
    } else {
        outbuf = reinterpret_cast<uint8_t*>(_alloca(size));
    }

    for (size_t i = 0; i < size; ++i) {
        ++m_x;
        m_y += m_state[m_x];
        std::swap(m_state[m_x], m_state[m_y]);
        outbuf[i] = inbuf[i] ^ m_state[(m_state[m_x] + m_state[m_y]) % std::size(m_state)];
    }

    nanobind::bytes out(outbuf, size);
    return out;
}
