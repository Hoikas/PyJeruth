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

from dataclasses import dataclass, field, fields, Field
from ipaddress import IPv4Address
import enum
from typing import *
from uuid import UUID

__all__ = [
    "NetField",
    "NetFieldType",
    "NetFieldValueT",
    "NetMsg",
    "TypedNetMsg",
    "fixed_buffer",
    "integer",
    "ipv4address",
    "is_netmsg_typed",
    "msg_id",
    "msg_size",
    "string",
    "STRING_ENCODING",
    "trans_id",
    "uuid",
    "variable_buffer",
    "validate_field",
    "validate_msg",
]

STRING_ENCODING = {
    1: "utf-8",
    2: "utf-16-le",
}

NetFieldValueT = TypeVar(
    "NetFieldValueT",
    int, bytes, list[int], tuple[int, ...], IPv4Address, str, UUID
)

class _MissingValue: pass
_MISSING = _MissingValue()


class NetFieldType(enum.Enum):
    MESSAGE_ID = enum.auto()
    MESSAGE_SIZE = enum.auto()
    TRANSACTION_ID = enum.auto()
    INTEGER = enum.auto()
    IPV4_ADDRESS = enum.auto()
    STRING = enum.auto()
    FIXED_BUFFER = enum.auto()
    VAR_BUFFER = enum.auto()
    UUID = enum.auto()


class NetField(TypedDict):
    type: NetFieldType
    size: int
    count: int


@dataclass
class NetMsg:
    msg_type: ClassVar

    def __post_init__(self):
        msg_id_field = next(self.iter_fields_by_type(NetFieldType.MESSAGE_ID), None)
        if msg_id_field is not None:
            assert self.msg_type is not None, "NetMsg subclasses with message id fields must have a message type class var set"
            setattr(self, msg_id_field.name, self.msg_type)

    @classmethod
    def iter_net_fields(cls) -> Generator[Tuple[str, Type[NetFieldValueT], NetField]]:
        for field in fields(cls):
            yield (
                field.name,
                cast(Type[NetFieldValueT], field.type),
                cast(NetField, field.metadata)
            )

    @overload
    @classmethod
    def iter_fields_by_type(
        cls,
        type: Literal[
            NetFieldType.INTEGER, NetFieldType.MESSAGE_ID, NetFieldType.MESSAGE_SIZE,
            NetFieldType.TRANSACTION_ID
        ]
    ) -> Generator[Field[int]]:
        ...
    @overload
    @classmethod
    def iter_fields_by_type(
        cls,
        type: Literal[NetFieldType.FIXED_BUFFER, NetFieldType.VAR_BUFFER]
    ) -> Generator[Field[bytes]]:
        ...
    @overload
    @classmethod
    def iter_fields_by_type(
        cls,
        type: Literal[NetFieldType.IPV4_ADDRESS]
    ) -> Generator[Field[IPv4Address]]:
        ...
    @overload
    @classmethod
    def iter_fields_by_type(
        cls,
        type: Literal[NetFieldType.STRING]
    ) -> Generator[Field[str]]:
        ...

    @classmethod
    def iter_fields_by_type(cls, type: NetFieldType):
        for field in fields(cls):
            if field.metadata["type"] == type:
                yield field


class TypedNetMsg(Protocol):
    msg_type: ClassVar[int]


def _is_netmsg_instantiated(obj: NetMsg | Type[NetMsg]) -> TypeIs[NetMsg]:
    if isinstance(obj, type):
        return False
    if hasattr(obj, "__origin__"):
        return False
    return True

def is_netmsg_typed(obj) -> TypeGuard[TypedNetMsg]:
    return issubclass(obj, NetMsg) and hasattr(obj, "msg_type")

def validate_field(
    msg_name: str,
    field_name: str,
    field_value_type: Type[NetFieldValueT],
    field_value: Any = _MISSING,
    *,
    type: NetFieldType,
    size: int,
    count: int
) -> None:
    match type:
        case NetFieldType.MESSAGE_ID | NetFieldType.MESSAGE_SIZE | NetFieldType.TRANSACTION_ID:
            if not issubclass(field_value_type, int):
                raise TypeError(f"{msg_name}.{field_name} annotated type must be int, not {field_value_type.__name__}")
            if field_value is not _MISSING:
                if not isinstance(field_value, int):
                    raise TypeError(f"{msg_name}.{field_name} must be an integer, not a {field_value.__class__.__name__}")
                if field_value.bit_length() > size * 8:
                    raise ValueError(f"{msg_name}.{field_name} {field_value:X=} overflows a {size * 8} bit integer")
            if count != 1:
                raise ValueError(f"{msg_name}.{field_name} should have a count of 1, not {count}")
            if size not in {1, 2, 4}:
                raise ValueError(f"{msg_name}.{field_name} should have a size of 1, 2, or 4, not {count}")
        case NetFieldType.INTEGER:
            origin_value_type = get_origin(field_value_type) or field_value_type
            if origin_value_type is list or origin_value_type is tuple:
                value_type_args = get_args(field_value_type)
                if not all((issubclass(i, int) for i in value_type_args)):
                    raise TypeError(f"{msg_name}.{field_name} annotated type arguments must be ints")
                if origin_value_type is tuple and len(value_type_args) != count:
                    raise TypeError(
                        f"{msg_name}.{field_name} annotated type arguments must be {count} ints, "
                        f"not {len(value_type_args)} ints")
            elif issubclass(origin_value_type, int):
                if count != 1:
                    raise TypeError(f"{msg_name}.{field_name} annotated type must be a list or tuple of ints")
            else:
                raise TypeError(f"{msg_name}.{field_name} annotated type must be a list or tuple of ints")

            if field_value is not _MISSING:
                if isinstance(field_value, int) and count == 1:
                    field_value = (field_value,)
                if not isinstance(field_value, (list, tuple)):
                    raise TypeError(f"{msg_name}.{field_name} must be a list or tuple of integers, not {field_value.__class__.__name__}")
                if len(field_value) != count:
                    raise ValueError(f"{msg_name}.{field_name} should have {count} elements, not {len(field_value)}")
                for i, value in enumerate(field_value):
                    if not isinstance(value, int):
                        raise TypeError(f"{msg_name}.{field_name} index {i} must be an integer, not {value.__class__.__name__}")
                    if value.bit_length() > size * 8:
                        raise ValueError(f"{msg_name}.{field_name} index {i} {value:X=} overflows a {size * 8} bit integer")
            if size not in {1, 2, 4}:
                raise ValueError(f"{msg_name}.{field_name} should have a size of 1, 2, or 4, not {count}")
        case NetFieldType.IPV4_ADDRESS:
            if field_value_type is not IPv4Address:
                raise TypeError(f"{msg_name}.{field_name} annotated type must be an IPv4Address, not a {field_value_type.__name__}")
            if field_value is not _MISSING:
                if not isinstance(field_value, IPv4Address):
                    raise TypeError(f"{msg_name}.{field_name} must be an IPv4Address, not a {field_value.__class__.__name__}")
            if count != 1:
                raise ValueError(f"{msg_name}.{field_name} should have a count of 1, not {count}")
            if size not in {1, 2, 4}:
                raise ValueError(f"{msg_name}.{field_name} should have a size of 1, 2, or 4, not {count}")
        case NetFieldType.STRING:
            if field_value_type is not str:
                raise TypeError(f"{msg_name}.{field_name} annotated type must be an str, not a {field_value_type.__name__}")
            if field_value is not _MISSING:
                if not isinstance(field_value, str):
                    raise TypeError(f"{msg_name}.{field_name} must be an str, not a {field_value.__class__.__name__}")
            if size not in STRING_ENCODING:
                raise ValueError(
                    f"{msg_name}.{field_name} character size must be "
                    f"{', '.join((str(i) for i in STRING_ENCODING.keys()))}"
                    f", not {size}"
                )
        case NetFieldType.FIXED_BUFFER:
            if field_value_type is not bytes:
                raise TypeError(f"{msg_name}.{field_name} annotated type must be a bytes object, not a {field_value_type.__name__}")
            if field_value is not _MISSING:
                if not isinstance(field_value, bytes):
                    raise TypeError(f"{msg_name}.{field_name} must be a bytes object, not a {field_value.__class__.__name__}")
                if len(field_value) != count:
                    raise ValueError(f"{msg_name}.{field_name} must be length {count}, not {len(field_value)}")
            if size != 1:
                raise ValueError(f"{msg_name}.{field_name} must have elements of size 1, not {size}")
        case NetFieldType.VAR_BUFFER:
            if field_value_type is not bytes:
                raise TypeError(f"{msg_name}.{field_name} annotated type must be a bytes object, not a {field_value_type.__name__}")
            if field_value is not _MISSING:
                if not isinstance(field_value, bytes):
                    raise TypeError(f"{msg_name}.{field_name} must be a bytes object, not a {field_value.__class__.__name__}")
                buffer_size = len(field_value)
                if buffer_size % size != 0:
                    raise ValueError(f"{msg_name}.{field_name} length must be a multiple of {size} {buffer_size=}")
        case NetFieldType.UUID:
            if field_value_type is not UUID:
                raise TypeError(f"{msg_name}.{field_name} annotated type must be an UUID, not a {field_value_type.__name__}")
            if field_value is not _MISSING:
                if not isinstance(field_value, UUID):
                    raise TypeError(f"{msg_name}.{field_name} must be an UUID, not a {field_value.__class__.__name__}")
            if size != 16:
                raise ValueError(f"{msg_name}.{field_name} must have elements of size 16, not {size}")
            if count != 1:
                raise ValueError(f"{msg_name}.{field_name} must be length 1, not {count}")
        case _:
            raise NotImplementedError

def validate_msg(msg: NetMsg | Type[NetMsg]):
    msg_name = msg.__class__.__name__ if _is_netmsg_instantiated(msg) else msg.__name__
    for field_name, field_value_type, field_info in msg.iter_net_fields():
        validate_field(
            msg_name,
            field_name,
            field_value_type,
            getattr(msg, field_name) if _is_netmsg_instantiated(msg) else _MISSING,
            **field_info
        )

def msg_id(size: int = 2, **kwargs) -> Any:
    assert "metadata" not in kwargs
    return field(
        init=False,
        metadata=NetField(type=NetFieldType.MESSAGE_ID, size=size, count=1),
        **kwargs
    )

def msg_size(size: int = 4, **kwargs) -> Any:
    assert "metadata" not in kwargs
    return field(
        default=0,
        metadata=NetField(type=NetFieldType.MESSAGE_SIZE, size=size, count=1),
        **kwargs
    )

def trans_id(**kwargs) -> Any:
    assert "metadata" not in kwargs
    return field(
        default=0,
        metadata=NetField(type=NetFieldType.TRANSACTION_ID, size=4, count=1),
        **kwargs
    )

def integer(*, size: Literal[1, 2, 4] = 4, count: int = 1, **kwargs) -> Any:
    assert "metadata" not in kwargs
    return field(
        default_factory=lambda: tuple([0] * count),
        metadata=NetField(type=NetFieldType.INTEGER, size=size, count=count),
        **kwargs
    )

def ipv4address(**kwargs) -> Any:
    assert "metadata" not in kwargs
    return field(
        default=IPv4Address(0),
        metadata=NetField(type=NetFieldType.IPV4_ADDRESS, size=4, count=1),
        **kwargs
    )

def string(*, max_size: int, **kwargs) -> Any:
    assert "metadata" not in kwargs
    return field(
        default="",
        metadata=NetField(type=NetFieldType.STRING, size=2, count=max_size),
        **kwargs
    )

def fixed_buffer(*, size: int, **kwargs) -> Any:
    assert "metadata" not in kwargs
    return field(
        default_factory=lambda: bytes([0] * size),
        metadata=NetField(type=NetFieldType.FIXED_BUFFER, size=1, count=size),
        **kwargs
    )

def variable_buffer(
    *,
    count_size: Literal[1, 2, 4] = 4,
    element_size: Literal[1, 2, 4] = 1,
    **kwargs
) -> Any:
    assert "metadata" not in kwargs
    return field(
        default=bytes(),
        metadata=NetField(type=NetFieldType.VAR_BUFFER, size=element_size, count=count_size),
        **kwargs
    )

def uuid(**kwargs) -> Any:
    assert "metadata" not in kwargs
    return field(
        default=UUID(int=0),
        metadata=NetField(type=NetFieldType.UUID, size=16, count=1),
        **kwargs
    )
