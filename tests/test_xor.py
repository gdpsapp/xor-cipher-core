import pytest
from xor_cipher_core import (
    cyclic_xor,
    cyclic_xor_in_place,
    xor,
    xor_in_place,
)


def test_xor():
    result = xor(b"Hello, world!", 0x42)
    assert result == b"\n'..-nb5-0.&c"


@pytest.mark.parametrize(
    "data",
    [
        pytest.param(
            b"Hello, world!", id="bytes"
        ),
        pytest.param(
            bytearray(b"Hello, world!"), id="bytearray"
        ),
        pytest.param(
            memoryview(bytearray(b"Hello, world!")), id="memoryview"
        ),
    ],
)
def test_cyclic_xor(data):
    result = cyclic_xor(data, b"BLOB")
    assert result == b"\n)#.-`o5->#&c"


def test_xor_in_place():
    data = bytearray(b"Hello, world!")
    xor_in_place(data, 0x42)
    assert bytes(data) == b"\n'..-nb5-0.&c"


@pytest.mark.parametrize(
    "data,exc_type,exc_msg",
    [
        pytest.param(
            b"Hello, world!",
            BufferError,
            " writable ",
            id="bytes",
        ),
        pytest.param(
            bytearray(b"Hello, world!"),
            None,
            None,
            id="bytearray",
        ),
        pytest.param(
            memoryview(bytearray(b"Hello, world!")),
            None,
            None,
            id="memoryview",
        ),
        pytest.param(
            memoryview(bytearray(b"Hello, world!"))[::-1],
            BufferError,
            " contiguous ",
            id="non_contiguous",
        ),
        pytest.param(
            memoryview(bytearray(b"Hello, world")).cast("H"),
            BufferError,
            "not compatible with u8",
            id="non_byte_item",
        ),
    ],
)
def test_cyclic_xor_in_place(data, exc_type, exc_msg):
    try:
        cyclic_xor_in_place(data, b"BLOB")
    except Exception as e:
        if exc_msg is None:
            raise
        assert isinstance(e, exc_type)
        assert exc_msg in str(e)
    else:
        assert bytes(data) == b"\n)#.-`o5->#&c"
        assert exc_msg is None
