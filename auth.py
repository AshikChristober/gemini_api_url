from supabase import create_client, Client
from dotenv import load_dotenv
import os

load_dotenv()

SUPABASE_URL = os.getenv("SUPABASE_URL")
SUPABASE_KEY = os.getenv("SUPABASE_KEY")

supabase: Client = create_client(SUPABASE_URL, SUPABASE_KEY)

def sign_up(email: str, password: str, full_name: str = ""):
    try:
        response = supabase.auth.sign_up({
            "email": email,
            "password": password,
            "user_metadata": {"full_name": full_name}
        })
        return {"success": True, "user": response.user, "message": "Registration successful!"}
    except Exception as e:
        return {"success": False, "user": None, "message": str(e)}

def sign_in(email: str, password: str):
    try:
        response = supabase.auth.sign_in_with_password({
            "email": email,
            "password": password
        })
        return {"success": True, "user": response.user, "message": "Login successful!"}
    except Exception as e:
        return {"success": False, "user": None, "message": str(e)}

def sign_out():
    try:
        supabase.auth.sign_out()
        return {"success": True, "message": "Logged out successfully!"}
    except Exception as e:
        return {"success": False, "message": str(e)}

def get_current_user():
    try:
        user = supabase.auth.get_user()
        return user.user
    except:
        return None

def is_authenticated():
    return get_current_user() is not None
