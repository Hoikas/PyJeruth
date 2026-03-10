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

#include <bit>
#include <memory>
#include <nanobind/nanobind.h>

#include "crypt.h"

// ===========================================================================

namespace
{
    enum class SHA
    {
        e_SHA0,
        e_SHA1,
    };

    template<typename T>
    constexpr inline T swap_big_endian(T value)
    {
        if constexpr (std::endian::native == std::endian::big)
            return value;
        return std::byteswap(value);
    }

    template<SHA _HashT>
    inline std::array<uint32_t, 5> internal_sha(const uint8_t* data, const size_t size)
    {
        // This algorithm was C++23-ized from Zrax's implementation found
        // in libHSPlasma.
        std::array<uint32_t, 5> hash{
            0x67452301,
            0xefcdab89,
            0x98badcfe,
            0x10325476,
            0xc3d2e1f0
        };

        std::unique_ptr<uint8_t[]> heap_buffer;
        uint8_t* bufp;

        // Preprocess the message to pad it to a multiple of 512 bits,
        // with the (Big Endian) size in bits tacked onto the end.
        constexpr size_t kStackBufSize = 1024;
        uint64_t buf_size = size + 1 + sizeof(uint64_t);
        if ((buf_size % 64) != 0)
            buf_size += 64 - (buf_size % 64);
        if (buf_size > kStackBufSize) {
            heap_buffer = std::make_unique<uint8_t[]>(buf_size);
            bufp = heap_buffer.get();
        } else {
            bufp = reinterpret_cast<uint8_t*>(_alloca(buf_size));
        }

        memcpy(bufp, data, size);
        memset(bufp + size, 0, buf_size - size);
        bufp[size] = 0x80;  // Append '1' bit to the end of the message
        uint64_t msg_size_bits = static_cast<uint64_t>(size) * 8;
        msg_size_bits = swap_big_endian(msg_size_bits);
        memcpy(bufp + buf_size - sizeof(msg_size_bits),
            &msg_size_bits, sizeof(msg_size_bits));

        uint8_t* end = bufp + buf_size;
        uint32_t work[80];
        while (bufp < end) {
            memcpy(work, bufp, 64);
            bufp += 64;

            for (size_t i = 0; i < 16; ++i)
                work[i] = swap_big_endian(work[i]);

            for (size_t i = 16; i < 80; ++i) {
                // SHA-1 difference: no rol32(work[i], 1)
                const uint32_t temp = work[i - 3] ^ work[i - 8] ^ work[i - 14] ^ work[i - 16];
                if constexpr (_HashT == SHA::e_SHA1)
                    work[i] = std::rotl(temp, 1);
                else
                    work[i] = temp;
            }

            std::array<uint32_t, 5> hv = hash;

            // Main SHA loop
            for (size_t i = 0; i < 20; ++i) {
                constexpr uint32_t K = 0x5a827999;
                const uint32_t f = (hv[1] & hv[2]) | (~hv[1] & hv[3]);
                const uint32_t temp = std::rotl(hv[0], 5) + f + hv[4] + K + work[i];
                hv[4] = hv[3];
                hv[3] = hv[2];
                hv[2] = std::rotl(hv[1], 30);
                hv[1] = hv[0];
                hv[0] = temp;
            }
            for (size_t i = 20; i < 40; ++i) {
                constexpr uint32_t K = 0x6ed9eba1;
                const uint32_t f = (hv[1] ^ hv[2] ^ hv[3]);
                const uint32_t temp = std::rotl(hv[0], 5) + f + hv[4] + K + work[i];
                hv[4] = hv[3];
                hv[3] = hv[2];
                hv[2] = std::rotl(hv[1], 30);
                hv[1] = hv[0];
                hv[0] = temp;
            }
            for (size_t i = 40; i < 60; ++i) {
                constexpr uint32_t K = 0x8f1bbcdc;
                const uint32_t f = (hv[1] & hv[2]) | (hv[1] & hv[3]) | (hv[2] & hv[3]);
                const uint32_t temp = std::rotl(hv[0], 5) + f + hv[4] + K + work[i];
                hv[4] = hv[3];
                hv[3] = hv[2];
                hv[2] = std::rotl(hv[1], 30);
                hv[1] = hv[0];
                hv[0] = temp;
            }
            for (size_t i = 60; i < 80; ++i) {
                constexpr uint32_t K = 0xca62c1d6;
                const uint32_t f = (hv[1] ^ hv[2] ^ hv[3]);
                const uint32_t temp = std::rotl(hv[0], 5) + f + hv[4] + K + work[i];
                hv[4] = hv[3];
                hv[3] = hv[2];
                hv[2] = std::rotl(hv[1], 30);
                hv[1] = hv[0];
                hv[0] = temp;
            }

            hash[0] += hv[0];
            hash[1] += hv[1];
            hash[2] += hv[2];
            hash[3] += hv[3];
            hash[4] += hv[4];
        }

        // Bring the output back to host endian
        for (size_t i = 0; i < std::size(hash); ++i)
            hash[i] = swap_big_endian(hash[i]);

        return hash;
    }
}

// ===========================================================================

std::array<uint32_t, 5> pyjeruth::sha0(nanobind::bytes data)
{
    return internal_sha<SHA::e_SHA0>(
        reinterpret_cast<const uint8_t*>(data.data()),
        data.size()
    );
}

std::array<uint32_t, 5> pyjeruth::sha1(nanobind::bytes data)
{
    return internal_sha<SHA::e_SHA1>(
        reinterpret_cast<const uint8_t*>(data.data()),
        data.size()
    );
}
