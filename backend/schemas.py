from datetime import datetime

from pydantic import BaseModel, Field


class AttackCreate(BaseModel):
    node_id: str = Field(..., min_length=1, max_length=100)
    source_ip: str = Field(..., min_length=1, max_length=45)

    protocol: str = Field(..., min_length=1, max_length=20)
    service: str = Field(..., min_length=1, max_length=50)

    endpoint: str | None = Field(default=None, max_length=255)
    method: str | None = Field(default=None, max_length=20)
    payload: str | None = None


class AttackResponse(BaseModel):
    id: int

    node_id: str
    source_ip: str
    protocol: str
    service: str

    endpoint: str | None
    method: str | None
    payload: str | None

    attack_type: str
    risk_score: int

    timestamp: datetime
    block_hash: str | None

    model_config = {
        "from_attributes": True
    }
