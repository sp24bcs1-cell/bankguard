from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, Field


def fits_bcrypt(password: str) -> str:
    # bcrypt reads at most 72 BYTES, and one character can take up to 4 bytes.
    if len(password.encode("utf-8")) > 72:
        raise ValueError("Password must be at most 72 bytes")
    return password


Password = Annotated[str, AfterValidator(fits_bcrypt)]
Username = Annotated[str, AfterValidator(str.lower)]  # Alice and alice are the same customer
OtpCode = Annotated[str, Field(pattern=r"^[0-9]{6}$")]


class RegisterIn(BaseModel):
    username: Username = Field(min_length=3, max_length=50, pattern=r"^[A-Za-z0-9_]+$")
    password: Password = Field(min_length=12)


class LoginIn(BaseModel):
    # Looser than RegisterIn on purpose: odd usernames are attack attempts we want in the log.
    username: Username = Field(max_length=50)
    password: Password


class OtpIn(BaseModel):
    challenge_id: str = Field(max_length=32)
    code: OtpCode


class TransferIn(BaseModel):
    payee: Username = Field(max_length=50)
    amount_paisa: int = Field(gt=0, le=100_000_000)  # at most Rs 1,000,000 per transfer


class DecisionIn(BaseModel):
    decision: Literal["confirm_attack", "false_alarm"]
