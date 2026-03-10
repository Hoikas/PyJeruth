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

#include <memory>
#include <nanobind/nanobind.h>
#include <nanobind/stl/array.h>

#include "crypt.h"

NB_MODULE(_pyjeruth, m)
{
    nanobind::class_<pyjeruth::arc4>(m, "ARC4")
        .def(nanobind::init<nanobind::bytes>())
        .def("transform", &pyjeruth::arc4::transform);

    m.def("sha0", pyjeruth::sha0);
    m.def("sha1", pyjeruth::sha1);
}
