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

from dataclasses import dataclass, make_dataclass
from ipaddress import IPv4Address
from uuid import UUID

import pytest

from pyjeruth.moul.protocol import *
from pyjeruth.moul import calc_msg_size

@pytest.mark.parametrize("msg_type", [i for i in NetMsg.__subclasses__()])
def test_msg_classes(msg_type: Type[NetMsg]):
    if msg_type.__subclasses__():
        for derived_msg_type in msg_type.__subclasses__():
            # This isn't really a hard error, just we are only set up for
            # something like NetMsg -> Auth2CliMsg -> Auth2Cli_ServerAddr
            # at most.
            assert not derived_msg_type.__subclasses__()
            validate_msg(derived_msg_type)
    else:
        validate_msg(msg_type)

def test_msg_ids():
    assert AuthPingRequest.msg_type == Cli2AuthMsgType.PingRequest

    msg = AuthPingRequest(ping_time=0)
    assert msg.msg_id == msg.msg_type

def test_msg_size_field():
    @dataclass(kw_only=True)
    class TestMsg(NetMsg):
        size: int = msg_size(size=4)
        string: str = string(max_size=1024)

    assert calc_msg_size(TestMsg()) == 6
    assert calc_msg_size(TestMsg(string="foo")) == 12
    assert calc_msg_size(AuthPingRequest()) == 14

def test_field_annotation_validation():
    def test_field(field_type: Type[NetFieldValueT], field_call: Callable, *args, **kwargs):
        TestMsg = make_dataclass(
            "TestMsg",
            [("value", field_type, field_call(*args, **kwargs))],
            bases=(NetMsg,),
            kw_only=True
        )
        validate_msg(TestMsg)

    test_field(int, msg_id)
    test_field(EncryptionMsgType, msg_id)
    test_field(int, trans_id)
    test_field(IPv4Address, ipv4address)
    test_field(str, string, max_size=1024)
    test_field(bytes, fixed_buffer, size=64)
    test_field(bytes, variable_buffer)
    test_field(UUID, uuid)

    with pytest.raises(TypeError):
        test_field(tuple[int, int], integer, count=4)
    with pytest.raises(TypeError):
        test_field(int, integer, count=4)
    with pytest.raises(TypeError):
        test_field(tuple[int, int], trans_id)
    with pytest.raises(TypeError):
        test_field(str, ipv4address)
    with pytest.raises(TypeError):
        test_field(int, string)
    with pytest.raises(TypeError):
        test_field(str, fixed_buffer)
    with pytest.raises(TypeError):
        test_field(str, variable_buffer)
    with pytest.raises(TypeError):
        test_field(str, uuid)

def test_field_value_validation():
    # While we could generate new message data classes on the fly as done above,
    # by making this message of basically all possible field types, we get default
    # value testing for free because the specific test items are testing filling in
    # single fields.
    @dataclass(kw_only=True)
    class TestMsg(NetMsg):
        array: tuple[int, int, int, int] = integer(size=2, count=4)
        buffer: bytes = fixed_buffer(size=16)
        byte: int = integer(size=1)
        ip: IPv4Address = ipv4address()
        string: str = string(max_size=12)
        uuid: UUID = uuid()

    validate_msg(TestMsg(array=(1, 2, 3, 4,)))
    validate_msg(TestMsg(buffer=bytes(range(16))))
    validate_msg(TestMsg(byte=0xFF))
    validate_msg(TestMsg(ip=IPv4Address("127.0.0.1")))
    validate_msg(TestMsg(string="foo"))
    validate_msg(TestMsg(uuid=UUID("ea489821-6c35-4bd0-9dae-bb17c585e680")))

    with pytest.raises(TypeError):
        validate_msg(TestMsg(array="foo"))  # type: ignore
    with pytest.raises(TypeError):
        validate_msg(TestMsg(array=1))  # type: ignore
    with pytest.raises(TypeError):
        validate_msg(TestMsg(array=(1, 2, "foo", 4)))  # type: ignore
    with pytest.raises(ValueError):
        validate_msg(TestMsg(array=(1, 2, 3))) # type: ignore
    with pytest.raises(ValueError):
        validate_msg(TestMsg(array=(1, 2, 3, 0xFFFFFFFF)))

    with pytest.raises(TypeError):
        validate_msg(TestMsg(buffer=0))  # type: ignore
    with pytest.raises(ValueError):
        validate_msg(TestMsg(buffer=bytes(range(256))))

    with pytest.raises(TypeError):
        validate_msg(TestMsg(byte="foo"))  # type: ignore
    with pytest.raises(ValueError):
        validate_msg(TestMsg(byte=(1, 2, 3, 4)))  # type: ignore
    with pytest.raises(ValueError):
        validate_msg(TestMsg(byte=0xFFFF))

    with pytest.raises(TypeError):
        validate_msg(TestMsg(ip="foo"))  # type: ignore

    with pytest.raises(TypeError):
        validate_msg(TestMsg(string=UUID(int=0)))  # type: ignore

    with pytest.raises(TypeError):
        validate_msg(TestMsg(uuid="foo"))  # type: ignore
