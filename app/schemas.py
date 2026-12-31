from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, ValidationInfo, field_validator
from zxcvbn import zxcvbn

from . import clean

SIMPLE_NAME = r"^[A-Za-z0-9_]+$"


class Form(BaseModel):
    """What every request body has in common.

    extra="forbid": a field we did not ask for is an error. Somebody who sends "role": "analyst" while
    registering is testing whether we are careless. strict: a number must be a number, not "100" or true.
    """
    model_config = ConfigDict(extra="forbid", strict=True)


def fits_bcrypt(password: str) -> str:
    # bcrypt reads at most 72 BYTES, and one character can take up to 4 bytes.
    if len(password.encode("utf-8")) > 72:
        raise ValueError("Password must be at most 72 bytes")
    return password


Password = Annotated[str, AfterValidator(fits_bcrypt)]
Username = Annotated[str, AfterValidator(clean.username)]  # Alice and alice are the same customer
OtpCode = Annotated[str, Field(pattern=r"^[0-9]{6}$")]


class RegisterIn(Form):
    username: Username = Field(min_length=3, max_length=50, pattern=SIMPLE_NAME)
    password: Password = Field(min_length=15)  # NIST SP 800-63B-4: 15 when it is the only factor

    @field_validator("password")
    @classmethod
    def hard_to_guess(cls, password: str, info: ValidationInfo) -> str:
        # NIST also asks to refuse common passwords, but NOT to demand symbols or capitals: people
        # answer that with "Password1!". zxcvbn estimates how many guesses an attacker needs (0-4).
        if zxcvbn(password, [info.data.get("username", "")])["score"] < 3:
            raise ValueError("This password is too easy to guess. Try four random words")
        return password


class StaffIn(RegisterIn):
    @field_validator("password")
    @classmethod
    def letters_and_numbers(cls, password: str) -> str:
        # PCI DSS 8.3.6 asks this for staff accounts. It does not apply to the bank's customers.
        if not (any(c.isalpha() for c in password) and any(c.isdigit() for c in password)):
            raise ValueError("Staff passwords need both letters and numbers")
        return password


class LoginIn(Form):
    # Looser than RegisterIn on purpose: odd usernames are attack attempts we want in the log. clean.username
    # makes them harmless first.
    username: Username = Field(max_length=50)
    password: Password


class OtpIn(Form):
    challenge_id: str = Field(max_length=32, pattern=r"^[A-Za-z0-9_-]+$")
    code: OtpCode


class TransferIn(Form):
    payee: Username = Field(max_length=50, pattern=SIMPLE_NAME)
    amount_paisa: int = Field(gt=0, le=100_000_000)  # at most Rs 1,000,000 per transfer


class GuardIn(Form):
    closed: bool
    wait_minutes: int = Field(ge=1, le=60)


class DecisionIn(Form):
    decision: Literal["confirm_attack", "false_alarm"]
