"""Pydantic schemas for Authentication, Session Management, and Role-Based Access Control (RBAC)."""
from enum import Enum
import re
from typing import List, Optional

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator, model_validator


class UserRole(str, Enum):
    ADMIN = "ADMIN"
    INVESTIGATOR = "INVESTIGATOR"
    USER = "USER"


def _validate_strong_password(value: str) -> str:
    if len(value) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    if not re.search(r"[A-Z]", value):
        raise ValueError("Password must include at least one uppercase letter.")
    if not re.search(r"[a-z]", value):
        raise ValueError("Password must include at least one lowercase letter.")
    if not re.search(r"[0-9!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>/?]", value):
        raise ValueError("Password must include at least one digit or special character.")
    return value


class RegisterRequest(BaseModel):
    # Extra fields (such as 'role') are strictly forbidden to block privilege escalation
    model_config = ConfigDict(extra="forbid")

    full_name: str = Field(..., min_length=2, max_length=100)
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=128)
    confirm_password: str = Field(..., min_length=8, max_length=128)
    accept_terms: bool = Field(...)

    @field_validator("full_name")
    @classmethod
    def clean_name(cls, v: str) -> str:
        cleaned = v.strip()
        if len(cleaned) < 2:
            raise ValueError("Full name must be at least 2 characters.")
        return cleaned

    @field_validator("password")
    @classmethod
    def check_password_strength(cls, v: str) -> str:
        return _validate_strong_password(v)

    @model_validator(mode="after")
    def validate_match_and_terms(self):
        if self.password != self.confirm_password:
            raise ValueError("Password and confirm password do not match.")
        if not self.accept_terms:
            raise ValueError("You must accept the Terms and Conditions to register.")
        return self


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=1, max_length=128)
    remember_me: bool = False


class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class ResetPasswordRequest(BaseModel):
    token: Optional[str] = Field(default=None, min_length=16, max_length=256)
    email: Optional[EmailStr] = None
    otp_code: Optional[str] = Field(default=None, pattern=r"^\d{6}$")
    new_password: str = Field(..., min_length=8, max_length=128)
    confirm_password: str = Field(..., min_length=8, max_length=128)

    @field_validator("new_password")
    @classmethod
    def check_new_pw(cls, v: str) -> str:
        return _validate_strong_password(v)

    @model_validator(mode="after")
    def verify_passwords_and_credential(self):
        if self.new_password != self.confirm_password:
            raise ValueError("New password and confirmation do not match.")
        has_token = bool((self.token or "").strip())
        has_otp = bool(self.email and self.otp_code)
        if not has_token and not has_otp:
            raise ValueError("Provide either a password reset token or your email and 6-digit reset OTP.")
        return self


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(..., min_length=1, max_length=128)
    new_password: str = Field(..., min_length=8, max_length=128)
    confirm_password: str = Field(..., min_length=8, max_length=128)

    @field_validator("new_password")
    @classmethod
    def check_new_pw(cls, v: str) -> str:
        return _validate_strong_password(v)

    @model_validator(mode="after")
    def verify_match(self):
        if self.new_password != self.confirm_password:
            raise ValueError("New password and confirmation do not match.")
        return self


class UpdateProfileRequest(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=100)


class UpdateUserRoleRequest(BaseModel):
    role: UserRole


class UpdateUserStatusRequest(BaseModel):
    is_active: bool


class UserPublic(BaseModel):
    id: str
    full_name: str
    email: str
    role: UserRole
    is_verified: bool
    is_active: bool
    otp_enabled: bool = False
    created_at: str
    updated_at: str
    last_login: Optional[str] = None


class RegisterResponse(BaseModel):
    message: str
    verification_required: bool = True
    delivery_mode: str = "smtp"
    expires_in: int = 300
    resend_cooldown_seconds: int = 60
    dev_verification_url: Optional[str] = None
    dev_otp: Optional[str] = None
    user: UserPublic


class VerifyEmailRequest(BaseModel):
    token: str = Field(..., min_length=16, max_length=256)


class VerifyEmailOtpRequest(BaseModel):
    email: EmailStr
    otp_code: str = Field(..., pattern=r"^\d{6}$")


class ResendVerificationRequest(BaseModel):
    email: EmailStr


class RequestLoginOtpRequest(BaseModel):
    email: EmailStr
    remember_me: bool = False


class ResendLoginOtpRequest(BaseModel):
    challenge_token: str = Field(..., min_length=16, max_length=2048)


class VerifyLoginOtpRequest(BaseModel):
    challenge_token: str = Field(..., min_length=16, max_length=2048)
    otp_code: str = Field(..., pattern=r"^\d{6}$")


class ToggleOtp2FARequest(BaseModel):
    enabled: bool
    current_password: str = Field(..., min_length=1, max_length=128)


class OtpChallengeResponse(BaseModel):
    otp_required: bool = True
    challenge_token: str
    purpose: str
    expires_in: int
    resend_cooldown_seconds: int = 60
    delivery_mode: str = "smtp"
    dev_otp: Optional[str] = None
    message: str


class AuthResponse(BaseModel):
    otp_required: bool = False
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserPublic


class AdminUsersListResponse(BaseModel):
    total: int
    users: List[UserPublic]
