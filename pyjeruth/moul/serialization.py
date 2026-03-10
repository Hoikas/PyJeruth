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

import io
from ipaddress import IPv4Address
import logging
from typing import *
from uuid import UUID

from pyjeruth.moul.protocol import (
    NetMsg, NetField, NetFieldType, NetFieldValueT, STRING_ENCODING, validate_field, validate_msg
)

NetMsgReceiveT = TypeVar("NetMsgReceiveT", bound=NetMsg, covariant=True)
NetMsgSendT = TypeVar("NetMsgSendT", bound=NetMsg, covariant=True)
Writer = io.Writer

class NetReader(Protocol):
    async def read(self, n: int = -1) -> bytes: ...
    async def readexactly(self, n: int) -> bytes: ...


class NetWriter(Protocol):
    def close(self): ...
    async def drain(self): ...
    def get_extra_info(self, name, default=None): ...
    def write(self, data: bytes): ...


def calc_msg_size(msg: NetMsg) -> int:
    return sum((
        _get_field_size(
            msg.__class__.__name__,
            field_name,
            field_value_type,
            field_info,
            getattr(msg, field_name)
        )
        for field_name, field_value_type, field_info in msg.iter_net_fields()
    ))

def _get_field_size(
    msg_name: str,
    field_name: str,
    field_value_type: Type[NetFieldValueT],
    field_info: NetField,
    field_value: Any
) -> int:
    validate_field(msg_name, field_name, field_value_type, field_value, **field_info)

    match field_info["type"]:
        case (
            NetFieldType.TRANSACTION_ID | NetFieldType.MESSAGE_SIZE |
            NetFieldType.MESSAGE_ID | NetFieldType.INTEGER |
            NetFieldType.IPV4_ADDRESS | NetFieldType.FIXED_BUFFER |
            NetFieldType.UUID
        ):
            return field_info["size"] * field_info["count"]
        case NetFieldType.STRING:
            assert isinstance(field_value, str)
            encoded_string = field_value.encode(STRING_ENCODING[field_info["size"]])
            return 2 + len(encoded_string)
        case NetFieldType.VAR_BUFFER:
            element_size, length_size = field_info["size"], field_info["count"]
            return length_size + (len(field_value) // element_size)
        case _:
            raise NotImplementedError

async def read_msg(
    msg_base: Type[NetMsgReceiveT],
    derived_msgs: Mapping[int, Type[NetMsgReceiveT]],
    reader: NetReader,
    log: logging.Logger | logging.LoggerAdapter | None = None,
    *,
    validate: bool = True
) -> NetMsgReceiveT:
    # The message base class should always include a message type field so we
    # can upcast the received buffer to the final message type. At least, that's
    # how it would work in the C++ world. What we'll do is read the fields into
    # a dictionary for the base class, grab the correct type and continue reading
    # from there.
    field_values = {
        field_name: await read_value(
            reader, msg_base.__name__, field_name, field_value_type, field_info
        )
        for field_name, field_value_type, field_info in msg_base.iter_net_fields()
    }

    msg_type_field = next(msg_base.iter_fields_by_type(NetFieldType.MESSAGE_ID), None)
    if msg_type_field is None:
        final_msg = msg_base(**field_values)
        if log is not None:
            log.debug("<RCV> %s", final_msg)
        if validate:
            validate_msg(final_msg)
        return final_msg

    # The message ID field is hidden from the init method, so we should remove it from
    # the values dict. We're unpacking that as a dict into the final message dataclass.
    base_msg_field_count = len(field_values)
    msg_id = field_values.pop(msg_type_field.name)
    assert isinstance(msg_id, int), "Message ID must be an integer"

    if final_msg_type := derived_msgs.get(msg_id):
        field_values.update({
            field_name: await read_value(
                reader, final_msg_type.__name__, field_name, field_value_type, field_info
            )
            for i, (field_name, field_value_type, field_info) in enumerate(final_msg_type.iter_net_fields())
            if i >= base_msg_field_count
        })
        final_msg = final_msg_type(**field_values)
        if log is not None:
            log.debug("<RCV> %s", final_msg)
        if validate:
            validate_msg(final_msg)
        return final_msg

    raise ValueError(f"Message ID 0x{msg_id:X}")

async def read_value(
    reader: NetReader,
    msg_name: str,
    field_name: str,
    field_value_type: Type[NetFieldValueT],
    field_info: NetField
):
    match field_info["type"]:
        case (
            NetFieldType.TRANSACTION_ID | NetFieldType.MESSAGE_SIZE |
            NetFieldType.MESSAGE_ID | NetFieldType.INTEGER
        ):
            assert issubclass(field_value_type, int)
            assert callable(field_value_type)
            count, size = field_info["count"], field_info["size"]
            field_values = [
                field_value_type(int.from_bytes(await reader.readexactly(size), byteorder="little"))
                for _ in range(count)
            ]
            if count == 1:
                return field_values[0]
            return field_values
        case NetFieldType.IPV4_ADDRESS:
            assert field_value_type is IPv4Address
            assert field_info["count"] == 1
            assert field_info["size"] == 4
            return IPv4Address(await reader.readexactly(4))
        case NetFieldType.STRING:
            assert field_value_type is str
            assert field_info["count"] == 1

            element_size = field_info["size"]
            str_size = int.from_bytes(await reader.readexactly(2), byteorder="little")
            str_value = await reader.readexactly(str_size * element_size)
            if codec_name := STRING_ENCODING.get(element_size):
                return str_value.decode(codec_name).rstrip("\0")
            else:
                raise ValueError(f"{msg_name} {field_name} {element_size=}")
        case NetFieldType.FIXED_BUFFER:
            assert field_value_type is bytes
            return await reader.readexactly(field_info["size"] * field_info["count"])
        case NetFieldType.VAR_BUFFER:
            assert field_value_type is bytes
            num_elements = int.from_bytes(
                await reader.readexactly(field_info["count"]),
                byteorder="little"
            )
            num_bytes = num_elements * field_info["size"]
            if num_bytes:
                return await reader.readexactly(num_bytes)
            return bytes()
        case NetFieldType.UUID:
            assert field_value_type is UUID
            assert field_info["count"] == 1
            assert field_info["size"] == 16
            return UUID(bytes_le=await reader.readexactly(16))

async def send_msg(
    writer: NetWriter,
    msg: NetMsg | tuple[NetMsg] | list[NetMsg],
    log: logging.Logger | logging.LoggerAdapter | None = None
) -> None:
    if isinstance(msg, NetMsg):
        msg = (msg,)

    buf = io.BytesIO()
    for i in msg:
        write_msg(buf, i, log)
    writer.write(buf.getvalue())
    await writer.drain()

def write_msg(
    buf: Writer,
    msg: NetMsg,
    log: logging.Logger | logging.LoggerAdapter | None
) -> None:
    msg_size_fields = [
        field_name
        for field_name, _, field_info in msg.iter_net_fields()
        if field_info["type"] == NetFieldType.MESSAGE_SIZE
    ]
    if msg_size_fields:
        msg_size = calc_msg_size(msg)
        for field_name in msg_size_fields:
            setattr(msg, field_name, msg_size)

    if log is not None:
        log.debug("<SND> %s", msg)

    for field_name, field_value_type, field_info in msg.iter_net_fields():
        field_value = getattr(msg, field_name)
        write_value(buf, msg.__class__.__name__, field_name, field_value_type, field_info, field_value)

def write_value(
    buf: Writer,
    msg_name: str,
    field_name: str,
    field_value_type: Type[NetFieldValueT],
    field_info: NetField,
    field_value: Any
) -> None:
    validate_field(msg_name, field_name, field_value_type, field_value, **field_info)
    match field_info["type"]:
        case NetFieldType.MESSAGE_ID | NetFieldType.MESSAGE_SIZE | NetFieldType.TRANSACTION_ID:
            assert isinstance(field_value, int)
            buf.write(field_value.to_bytes(field_info["size"], byteorder="little"))
        case NetFieldType.INTEGER:
            assert field_info["size"] in {1, 2, 4}
            if field_info["count"] == 1 and not isinstance(field_value, (list, tuple)):
                field_value = (field_value,)
            for value in field_value:
                assert isinstance(value, int)
                buf.write(value.to_bytes(field_info["size"], byteorder="little"))
        case NetFieldType.IPV4_ADDRESS:
            assert isinstance(field_value, IPv4Address)
            assert field_info["count"] == 1
            assert field_info["size"] == 4
            buf.write(field_value.packed)
        case NetFieldType.STRING:
            assert isinstance(field_value, str)
            char_size = field_info["size"]
            encoded_value = field_value.encode(STRING_ENCODING[char_size])
            encoded_length = len(encoded_value) // char_size
            buf.write(encoded_length.to_bytes(2, byteorder="little"))
            buf.write(encoded_value)
        case NetFieldType.FIXED_BUFFER:
            assert isinstance(field_value, bytes)
            expected_size = field_info["size"] * field_info["count"]
            buffer_size = len(field_value)
            assert buffer_size == expected_size
            buf.write(field_value)
        case NetFieldType.VAR_BUFFER:
            assert isinstance(field_value, bytes)

            buffer_size = len(field_value)
            element_size, length_size = field_info["size"], field_info["count"]

            num_elements = buffer_size // element_size
            buf.write(num_elements.to_bytes(length_size, byteorder="little"))
            if field_value:
                buf.write(field_value)
        case NetFieldType.UUID:
            assert isinstance(field_value, UUID)
            assert field_info["count"] == 1
            assert field_info["size"] == 16
            buf.write(field_value.bytes_le)
        case _:
            raise NotImplementedError
