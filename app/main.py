from __future__ import annotations
import uuid
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.config import settings
from app.database import Base, engine
from app.routers import auth, sync, teacher


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Автоматичне створення таблиць у PostgreSQL при старті сервера
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield


app = FastAPI(
    title=settings.PROJECT_NAME,
    description="Захищений REST API-шлюз синхронізації та аналітики для освітньої гри «Ars Combinatoria»",
    version="1.0.0",
    lifespan=lifespan,
)

# Сувора політика CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:8000", "http://127.0.0.1:8000"],
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type"],
)


# Додавання заголовків безпеки до кожної відповіді API (ПР №8)
@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    return response


# Глобальне перехоплення помилок без витоку Stack Trace (ПР №8)
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    trace_id = str(uuid.uuid4())
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={
            "detail": "Внутрішня помилка сервера. Зверніться до адміністратора.",
            "trace_id": trace_id,
        },
    )


app.include_router(auth.router)
app.include_router(sync.router)
app.include_router(teacher.router)


@app.get("/health", tags=["System"])
async def health_check():
    return {"status": "ok", "service": settings.PROJECT_NAME}