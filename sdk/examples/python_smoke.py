#!/usr/bin/env python3
import ctypes
import json
import os
import platform
import sys
import time
from pathlib import Path

AXON_ABI_VERSION = 1
AXON_OK = 0
AXON_ERR_INVALID_ARG = 1
AXON_ERR_NULL_POINTER = 2
AXON_ERR_ABI_MISMATCH = 3
AXON_ERR_PERMISSION_DENIED = 12

AXON_EVENT_NONE = 0
AXON_EVENT_RELAY_CONNECTED = 1
AXON_EVENT_IM_MESSAGE = 100
AXON_EVENT_TERM_OUTPUT = 200


class AxonBytes(ctypes.Structure):
    _fields_ = [
        ("ptr", ctypes.POINTER(ctypes.c_uint8)),
        ("len", ctypes.c_size_t),
    ]


class AxonError(ctypes.Structure):
    _fields_ = [
        ("code", ctypes.c_int32),
        ("message", ctypes.c_void_p),
    ]


class AxonClientConfig(ctypes.Structure):
    _fields_ = [
        ("abi_version", ctypes.c_uint32),
        ("struct_size", ctypes.c_uint32),
        ("data_dir", ctypes.c_char_p),
        ("config_json", ctypes.c_char_p),
    ]


class AxonEvent(ctypes.Structure):
    _fields_ = [
        ("event_type", ctypes.c_uint32),
        ("payload", AxonBytes),
    ]


LOG_CB_TYPE = ctypes.CFUNCTYPE(
    None,
    ctypes.c_uint8,
    ctypes.c_char_p,
    ctypes.c_char_p,
    ctypes.c_void_p,
)


def default_lib_path() -> str:
    env_path = os.environ.get("AXON_LIB_PATH")
    if env_path:
        return env_path
    root = Path(__file__).resolve().parents[2]
    system = platform.system().lower()
    if system == "windows":
        names = ["axon.dll"]
    elif system == "darwin":
        names = ["libaxon.dylib"]
    else:
        names = ["libaxon.so"]
    for profile in ("debug", "release"):
        for name in names:
            cand = root / "target" / profile / name
            if cand.is_file():
                return str(cand)
    raise FileNotFoundError("Could not locate libaxon shared library; set AXON_LIB_PATH")


def load_sdk() -> ctypes.CDLL:
    lib = ctypes.CDLL(default_lib_path())

    lib.axon_abi_version.argtypes = []
    lib.axon_abi_version.restype = ctypes.c_uint32

    lib.axon_version_string.argtypes = []
    lib.axon_version_string.restype = ctypes.c_char_p

    lib.axon_string_free.argtypes = [ctypes.c_void_p]
    lib.axon_string_free.restype = None

    lib.axon_error_free.argtypes = [ctypes.POINTER(AxonError)]
    lib.axon_error_free.restype = None

    lib.axon_event_free.argtypes = [ctypes.POINTER(AxonEvent)]
    lib.axon_event_free.restype = None

    lib.axon_set_log_callback.argtypes = [LOG_CB_TYPE, ctypes.c_void_p]
    lib.axon_set_log_callback.restype = ctypes.c_int32

    lib.axon_identity_generate_user.argtypes = [
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(AxonError),
    ]
    lib.axon_identity_generate_user.restype = ctypes.c_int32

    lib.axon_identity_provision_device.argtypes = [
        ctypes.c_char_p,
        ctypes.c_uint8,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(AxonError),
    ]
    lib.axon_identity_provision_device.restype = ctypes.c_int32

    lib.axon_identity_export_contact_card.argtypes = [
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(AxonError),
    ]
    lib.axon_identity_export_contact_card.restype = ctypes.c_int32

    lib.axon_client_create.argtypes = [
        ctypes.POINTER(AxonClientConfig),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(AxonError),
    ]
    lib.axon_client_create.restype = ctypes.c_int32

    lib.axon_client_start.argtypes = [ctypes.c_void_p, ctypes.POINTER(AxonError)]
    lib.axon_client_start.restype = ctypes.c_int32

    lib.axon_client_stop.argtypes = [ctypes.c_void_p, ctypes.POINTER(AxonError)]
    lib.axon_client_stop.restype = ctypes.c_int32

    lib.axon_client_destroy.argtypes = [ctypes.c_void_p]
    lib.axon_client_destroy.restype = None

    lib.axon_client_wait_connected.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(AxonError),
    ]
    lib.axon_client_wait_connected.restype = ctypes.c_int32

    lib.axon_client_get_status_json.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(AxonError),
    ]
    lib.axon_client_get_status_json.restype = ctypes.c_int32

    lib.axon_client_poll_event.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(AxonEvent),
        ctypes.POINTER(AxonError),
    ]
    lib.axon_client_poll_event.restype = ctypes.c_int32

    lib.axon_im_add_contact_json.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(AxonError),
    ]
    lib.axon_im_add_contact_json.restype = ctypes.c_int32

    lib.axon_im_send_text.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(AxonError),
    ]
    lib.axon_im_send_text.restype = ctypes.c_int32

    lib.axon_term_create.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(AxonError),
    ]
    lib.axon_term_create.restype = ctypes.c_int32

    lib.axon_term_write.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.POINTER(AxonError),
    ]
    lib.axon_term_write.restype = ctypes.c_int32

    lib.axon_term_close.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_char_p,
        ctypes.POINTER(AxonError),
    ]
    lib.axon_term_close.restype = ctypes.c_int32

    return lib


def take_owned_string(lib: ctypes.CDLL, ptr: ctypes.c_void_p) -> str:
    if not ptr.value:
        return ""
    try:
        return ctypes.cast(ptr, ctypes.c_char_p).value.decode("utf-8")
    finally:
        lib.axon_string_free(ptr)


def err_message(lib: ctypes.CDLL, err: AxonError) -> str:
    msg = ""
    if err.message:
        msg = ctypes.cast(err.message, ctypes.c_char_p).value.decode("utf-8", errors="replace")
    lib.axon_error_free(ctypes.byref(err))
    return msg


def main() -> int:
    lib = load_sdk()
    assert lib.axon_abi_version() == AXON_ABI_VERSION
    version = lib.axon_version_string().decode("utf-8")
    assert len(version) > 0

    log_hits = [0]

    @LOG_CB_TYPE
    def log_cb(level, target, message, user_data):
        log_hits[0] += 1

    assert lib.axon_set_log_callback(log_cb, None) == AXON_OK

    try:
        err = AxonError()
        out_client = ctypes.c_void_p()
        rc = lib.axon_client_create(None, ctypes.byref(out_client), ctypes.byref(err))
        assert rc == AXON_ERR_NULL_POINTER, f"expected NULL_POINTER, got {rc}"
        err_message(lib, err)

        bad_cfg = AxonClientConfig(
            abi_version=99,
            struct_size=ctypes.sizeof(AxonClientConfig),
            data_dir=None,
            config_json=b"{}",
        )
        rc = lib.axon_client_create(
            ctypes.byref(bad_cfg), ctypes.byref(out_client), ctypes.byref(err)
        )
        assert rc == AXON_ERR_ABI_MISMATCH, f"expected ABI_MISMATCH, got {rc}"
        err_message(lib, err)

        user_ptr = ctypes.c_void_p()
        rc = lib.axon_identity_generate_user(ctypes.byref(user_ptr), ctypes.byref(err))
        assert rc == AXON_OK, err_message(lib, err)
        user_info = json.loads(take_owned_string(lib, user_ptr))

        user_secret = os.environ.get("AXON_TEST_USER_SECRET_HEX") or user_info["user_secret_hex"]
        dev_ptr = ctypes.c_void_p()
        rc = lib.axon_identity_provision_device(
            user_secret.encode("utf-8"),
            1,
            86400,
            77,
            ctypes.byref(dev_ptr),
            ctypes.byref(err),
        )
        assert rc == AXON_OK, err_message(lib, err)
        device_bundle = json.loads(take_owned_string(lib, dev_ptr))

        card_ptr = ctypes.c_void_p()
        rc = lib.axon_identity_export_contact_card(
            json.dumps(device_bundle).encode("utf-8"),
            b"Py-Smoke",
            ctypes.byref(card_ptr),
            ctypes.byref(err),
        )
        assert rc == AXON_OK, err_message(lib, err)
        card = json.loads(take_owned_string(lib, card_ptr))
        assert card["display_name"] == "Py-Smoke"

        relay_addr = os.environ.get("AXON_TEST_RELAY_ADDR")
        spki_pin = os.environ.get("AXON_TEST_SPKI_PIN")
        relay_pub = os.environ.get("AXON_TEST_RELAY_PUBKEY")

        if relay_addr and spki_pin and relay_pub:
            server_name = os.environ.get("AXON_TEST_SERVER_NAME") or "localhost"
            cfg_dict = {
                "identity_json": device_bundle,
                "relay_addr": relay_addr,
                "server_name": server_name,
                "spki_pins": [spki_pin],
                "relay_pubkey_hex": relay_pub,
                "enable_lan": False,
                "enable_mdns": False,
                "relay_only": True,
            }
            invite = os.environ.get("AXON_TEST_INVITE")
            if invite:
                cfg_dict["invite_code"] = invite

            data_dir = os.environ.get("AXON_TEST_DATA_DIR")
            cfg = AxonClientConfig(
                abi_version=AXON_ABI_VERSION,
                struct_size=ctypes.sizeof(AxonClientConfig),
                data_dir=data_dir.encode("utf-8") if data_dir else None,
                config_json=json.dumps(cfg_dict).encode("utf-8"),
            )
            client = ctypes.c_void_p()
            rc = lib.axon_client_create(ctypes.byref(cfg), ctypes.byref(client), ctypes.byref(err))
            assert rc == AXON_OK, err_message(lib, err)
            try:
                rc = lib.axon_client_start(client, ctypes.byref(err))
                assert rc == AXON_OK, err_message(lib, err)

                rc = lib.axon_client_wait_connected(client, 8000, ctypes.byref(err))
                assert rc == AXON_OK, err_message(lib, err)

                status_ptr = ctypes.c_void_p()
                rc = lib.axon_client_get_status_json(
                    client, ctypes.byref(status_ptr), ctypes.byref(err)
                )
                assert rc == AXON_OK, err_message(lib, err)
                status = json.loads(take_owned_string(lib, status_ptr))
                assert status["relay_connected"] is True

                peer_contact = os.environ.get("AXON_TEST_PEER_CONTACT_JSON")
                peer_user_id = os.environ.get("AXON_TEST_PEER_USER_ID")
                if peer_contact and peer_user_id:
                    sc_ptr = ctypes.c_void_p()
                    rc = lib.axon_im_add_contact_json(
                        client,
                        peer_contact.encode("utf-8"),
                        ctypes.byref(sc_ptr),
                        ctypes.byref(err),
                    )
                    assert rc == AXON_OK, err_message(lib, err)
                    sc = take_owned_string(lib, sc_ptr)
                    assert len(sc) > 0

                    msg_ptr = ctypes.c_void_p()
                    rc = lib.axon_im_send_text(
                        client,
                        peer_user_id.encode("utf-8"),
                        b"hello-from-python-ctypes",
                        ctypes.byref(msg_ptr),
                        ctypes.byref(err),
                    )
                    assert rc == AXON_OK, err_message(lib, err)
                    assert len(take_owned_string(lib, msg_ptr)) > 0

                host_id = os.environ.get("AXON_TEST_HOST_DEVICE_ID")
                if host_id:
                    sess_ptr = ctypes.c_void_p()
                    rc = lib.axon_term_create(
                        client,
                        host_id.encode("utf-8"),
                        json.dumps(
                            {"name": "py-term", "cols": 100, "rows": 30, "attach_mode": 1}
                        ).encode("utf-8"),
                        ctypes.byref(sess_ptr),
                        ctypes.byref(err),
                    )
                    assert rc == AXON_OK, err_message(lib, err)
                    sess = json.loads(take_owned_string(lib, sess_ptr))
                    sid = sess["session_id"].encode("utf-8")

                    cmd = b"echo PYTHON_CTYPES_TERM_OK\n"
                    rc = lib.axon_term_write(
                        client, sid, cmd, len(cmd), ctypes.byref(err)
                    )
                    assert rc == AXON_OK, err_message(lib, err)

                    saw_ok = False
                    deadline = time.monotonic() + 8.0
                    while time.monotonic() < deadline and not saw_ok:
                        ev = AxonEvent()
                        rc = lib.axon_client_poll_event(
                            client, 200, ctypes.byref(ev), ctypes.byref(err)
                        )
                        assert rc == AXON_OK, err_message(lib, err)
                        try:
                            if ev.event_type == AXON_EVENT_TERM_OUTPUT and ev.payload.len > 0:
                                raw = ctypes.string_at(ev.payload.ptr, ev.payload.len)
                                payload = json.loads(raw.decode("utf-8"))
                                if "PYTHON_CTYPES_TERM_OK" in payload.get("data_utf8_lossy", ""):
                                    saw_ok = True
                        finally:
                            lib.axon_event_free(ctypes.byref(ev))
                    assert saw_ok, "did not observe PYTHON_CTYPES_TERM_OK"

                    rc = lib.axon_term_close(
                        client, host_id.encode("utf-8"), sid, ctypes.byref(err)
                    )
                    assert rc == AXON_OK, err_message(lib, err)

                rc = lib.axon_client_stop(client, ctypes.byref(err))
                assert rc == AXON_OK, err_message(lib, err)
            finally:
                lib.axon_client_destroy(client)

            assert log_hits[0] > 0, "expected host Python log callback to be invoked"

        print(f"python_smoke OK (abi={AXON_ABI_VERSION}, version={version}, logs={log_hits[0]})")
        return 0
    finally:
        lib.axon_set_log_callback(LOG_CB_TYPE(0), None)


if __name__ == "__main__":
    sys.exit(main())
