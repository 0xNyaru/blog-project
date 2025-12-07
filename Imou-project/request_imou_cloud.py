import requests
from datetime import datetime, timedelta, timezone
import random
import string
import hmac
import hashlib
import base64
import json
import os
import gzip
import zlib
from rich import print


CLIENTUA = "<CLIENTUA>"


def hmac_sha256_base64(data, key):
    key_bytes = key.encode("utf-8")
    data_bytes = data.encode("utf-8")
    hmac_result = hmac.new(key_bytes, data_bytes, hashlib.sha256).digest()
    return base64.b64encode(hmac_result).decode("utf-8")


def md5(data):
    return hashlib.md5(data.encode()).hexdigest()


def set_date(date: datetime, timing_offset: int) -> str:
    if date.tzinfo is None:
        date = date.replace(tzinfo=timezone.utc)

    adjusted = date + timedelta(milliseconds=timing_offset)
    return adjusted.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def random_string(length):
    charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"
    assert len(charset) == 62

    random_bytes = os.urandom(length)
    result = []

    for b in random_bytes:
        tmp = ((b >> 1) * 0x85) >> 12
        index = (b - tmp * 0x3E) & 0xFF
        index = index % len(charset)
        result.append(charset[index])

    return "".join(result)


def raw_gzip(data: str) -> bytes:
    # GZIP header: ID1, ID2, CM, FLG, MTIME (4 bytes), XFL, OS
    header = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x00"

    # Raw deflate (no zlib header) with best compression
    compressed = zlib.compress(data.encode("utf-8"), level=9)[2:-4]

    # GZIP footer: CRC32 + ISIZE
    crc = zlib.crc32(data.encode("utf-8")) & 0xFFFFFFFF
    isize = len(data.encode("utf-8")) & 0xFFFFFFFF
    footer = crc.to_bytes(4, "little") + isize.to_bytes(4, "little")

    return header + compressed + footer


def base64_md5(data: str) -> str:
    md5_digest = hashlib.md5(data.encode()).digest()
    return base64.b64encode(md5_digest).decode()


def generate_signature_and_headers(
    method, uri, contentMD5, apiver, username, secret, sessionId
):
    # Winter time: UTC+1 → offset -1 hours
    date = set_date(datetime.now(), -1 * 60 * 60 * 1000)
    nonce = random_string(32)
    data = (
        f"{method}\n"
        f"{uri}\n"
        f"{contentMD5}\n"
        "application/json; charset=utf-8\n"
        f"x-pcs-apiver:{apiver}\n"
        f"x-pcs-client-ua:{CLIENTUA}\n"
        f"x-pcs-date:{date}\n"
        f"x-pcs-nonce:{nonce}\n"
    )
    if sessionId is not None:
        data += f"x-pcs-session-id:{sessionId}\n"
    data += f"x-pcs-username:{username}\n"

    signature = hmac_sha256_base64(data, md5(secret))

    headers = {
        "X-Pcs-Client-Ua": CLIENTUA,
        "X-Pcs-Date": date,
        "X-Pcs-Username": username,
        "X-Pcs-Apiver": apiver,
        "Content-Md5": contentMD5,
        "X-Pcs-Nonce": nonce,
        "X-Pcs-Signature": signature,
        "Content-Type": "application/json; charset=utf-8",
        "User-Agent": "okhttp/3.12.1",
        "Timeout": "10000",
    }
    if sessionId is not None:
        headers["X-Pcs-Session-Id"] = sessionId

    return signature, headers


def get_token(username, password):
    body = json.dumps(
        {"data": {"gpsInfo": {"latitude": 0.0, "longitude": 0.0}}},
        separators=(",", ":"),
    )
    signature, headers = generate_signature_and_headers(
        "POST",
        "/pcs/v1/user.account.GetToken",
        base64_md5(body),
        "191204",
        f"account\\{username}",
        hashlib.md5(password).hexdigest(),
        None,
    )
    headers["Content-Encoding"] = "gzip"
    headers["Accept-Encoding"] = "gzip, deflate, br"

    print("signature: ", signature, "headers: ", headers)

    resp = requests.post(
        f"https://app-v2.easy4ipcloud.com/pcs/v1/user.account.GetToken",
        headers=headers,
        data=raw_gzip(body),
    )

    print("Status Code:", resp.status_code)
    print("Headers:", resp.headers)
    print("body", resp.json())
    return resp.json().get("data")


def login(sessionId, username, token):
    body = json.dumps(
        {"data": {"timezoneOffset": 3600}},
        separators=(",", ":"),
    )

    signature, headers = generate_signature_and_headers(
        "POST",
        "/pcs/v1/user.account.Login",
        base64_md5(body),
        "191204",
        f"uuid\\{username}",
        token,
        sessionId,
    )
    headers["Content-Encoding"] = "gzip"
    headers["Accept-Encoding"] = "gzip, deflate, br"

    resp = requests.post(
        f"https://app-fk.imoulife.com/pcs/v1/user.account.Login",
        headers=headers,
        data=raw_gzip(body),
    )

    print("Status Code:", resp.status_code)
    print("body", resp.json())


def perform_request(
    proto, host, uri, method, body, apiver, username, token, sessionId, gziped=True
):
    body = json.dumps(
        body,
        separators=(",", ":"),
    )

    signature, headers = generate_signature_and_headers(
        method,
        uri,
        base64_md5(body),
        apiver,
        username,
        token,
        sessionId,
    )

    if gziped:
        body = raw_gzip(body)
        headers["Content-Encoding"] = "gzip"
        headers["Accept-Encoding"] = "gzip, deflate, br"

    resp = requests.post(
        f"{proto}://{host}{uri}",
        headers=headers,
        data=body,
    )

    print("Status Code:", resp.status_code)
    print("Headers:", resp.headers)
    print("Body", resp.json())


login_resp = get_token("<EMAIL>", b"<PASSWORD>")

login(login_resp["sessionId"], f"uuid\\{login_resp['username']}", login_resp["token"])

# example
perform_request(
    "https",
    "app-fk.imoulife.com",
    "/pcs/v1/device.info.BasicInfoGet",
    "POST",
    {"data": {"productId": "<PRODUCTID>", "deviceId": "<DEVICEID>"}},
    "191204",
    f"uuid\\{login_resp['username']}",
    login_resp["token"],
    login_resp["sessionId"],
    False,
)
