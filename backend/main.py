from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.routers import attacks, blockchain
from backend.database import Base, engine
from backend import models


Base.metadata.create_all(bind=engine)


app = FastAPI(
    title="IoT Honeypot Backend",
    description="Backend API for the Honeypot for IoT Security Using Blockchain project",
    version="1.0.0"
)


app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


app.include_router(attacks.router)
app.include_router(blockchain.router)


@app.get("/", tags=["System"])
def root():
    return {
        "message": "IoT Honeypot Backend is running",
        "status": "online"
    }


@app.get("/health", tags=["System"])
def health_check():
    return {
        "status": "healthy"
    }