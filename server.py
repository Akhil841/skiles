from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import base64

import uvicorn

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel
import logging

app = FastAPI()

logging.basicConfig(level=logging.DEBUG)
logger = logging.getLogger("uvicorn")


class EncryptRequest(BaseModel):
    data: str  # plaintext string to encrypt


class LoginRequest(BaseModel):
    username: str
    plaintext_password: str  # plaintext password to verify


ENCRYPTION_KEY = bytes.fromhex(
    "1f5f8ce64033856c95cd4eabe3c26c03291e0b3a0f3247309205250eb142d964"
)

ENCRYPTION_NONCE = b"\x00" * 12

usernames = [
    "isnorve",
    "bmtooum",
    "lyebakr",
    "odarjn",
    "onlae'",
    "buj-babralda",
    "hortyw",
    "ssiekl",
    "ilulmn",
    "enwgi",
    "bnoronis",
    "beiremal",
    "adrnom",
    "drbi",
    "nohjosn",
    "reso",
    "aalwelc",
    "hans",
    "esmja",
    "nturda",
]

encrypted_passwords = [
    "Kq00n84slGlKz1jU0/r636C2ScBq0w==",
    "Kq42msorgBhNNGHMXGY1Ko3tw7OPLc0=",
    "f+5kyZBzoT3nlyXTYp5eMM0ry4B27A==",
    "autg3ItkhlEA+0rozYw6AQdeYRlRRKdA2Q==",
    "ev5mn80uVdX+leSF+1H0A0YYL5nllQ==",
    "dvNrxZpkrT7gNzC7YKbvTqkbNFejGw==",
    "K6w1ns8t07WvEwf+II1OciPgTkMlHQ==",
    "Kq42msorgFsKBKxLXvuqRlTMNpz9FfnttQ==",
    "Kq42msorgFuolKS1WZsnbeV78/MphPra",
    "a/123YhyxQfTZFVkcva0NWO3eg1XaNyO",
    "cvBq2Jpk2BboUzuFWVAH/Imuq390TO/V",
    "Kq42msorgFsKFwH+DEZpdnejcixzndCyhCw=",
    "autg3ItkhkGYfBQzieKsrbDkiHkhxXo=",
    "Kq42n80uVYgM/4Fke6J0O1V5j22LSQ==",
    "a/123YhyxQcCV3teSDrYzutaBDbQa1wXOQ==",
    "Kq42msor1CVnjcCE1fDqMS13giog6w==",
    "Kq42msqJW9b66Qs3eP0FFO6TnzMX",
    "autg3ItkUKIgcHRbHSn0EWQK0d7bFw==",
    "aPlm3JppV+2gzNQNts3Fj/6rgyukog==",
    "Kq00n84shlJuktlo1jn21Y1vl2Q70+CV",
]


def encrypt_pii(plaintext: bytes) -> dict:
    aesgcm = AESGCM(ENCRYPTION_KEY)
    ciphertext = aesgcm.encrypt(ENCRYPTION_NONCE, plaintext, None)
    c, ghash = ciphertext[:-16], ciphertext[-16:]
    return {
        "nonce": base64.b64encode(ENCRYPTION_NONCE).decode("utf-8"),
        "ciphertext": base64.b64encode(c).decode("utf-8"),
        "ghash": base64.b64encode(ghash).decode("utf-8"),
    }


@app.post("/encrypt_pii")
async def encrypt_endpoint(payload: EncryptRequest):
    try:
        plaintext = payload.data.encode()
        encrypted = encrypt_pii(plaintext)
        return encrypted
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/login")
async def login_endpoint(payload: LoginRequest):
    try:
        # Find the user
        user_index = usernames.index(payload.username)
        if user_index == -1:
            raise HTTPException(
                status_code=404, detail=f"User '{payload.username}' not found"
            )

        aesgcm = AESGCM(ENCRYPTION_KEY)
        encrypted_password = base64.b64encode(
            aesgcm.encrypt(ENCRYPTION_NONCE, payload.plaintext_password.encode(), None)
        ).decode("utf-8")

        # Verify the encrypted password
        if encrypted_password != encrypted_passwords[user_index]:
            raise HTTPException(
                status_code=401,
                detail=f"Invalid password for user '{payload.username}'",
            )

        # If everything is correct, return a success message
        logger.info(f"User '{payload.username}' logged in successfully")
        return {"message": f"Login successful as {payload.username}!!!!!"}

    except Exception as e:
        logger.error(f"Error logging in user '{payload.username}': {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))


if __name__ == "__main__":
    uvicorn.run(app, host="localhost", port=3455, log_level="debug")
