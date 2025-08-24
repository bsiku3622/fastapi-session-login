from fastapi import FastAPI
from routes import users, auth

app = FastAPI()


@app.get("/")
def root():
    return {"message": "Developed by Jaewon Baek."}


app.include_router(users.router, prefix="/users", tags=["Users"])
app.include_router(auth.router, prefix="/auth", tags=["Auth"])
