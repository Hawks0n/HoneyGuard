from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend import models
from backend.database import Base, engine
from backend.routers import attacks, blockchain, dashboard


# Create database tables
Base.metadata.create_all(bind=engine)


app = FastAPI(
    title="IoT Honeypot Backend",
    description=(
        "Backend API for the Honeypot for IoT Security "
        "Using Blockchain project"
    ),
    version="1.0.0"
)


# CORS configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Register API routers
app.include_router(attacks.router)
app.include_router(blockchain.router)
app.include_router(dashboard.router)


# System endpoints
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