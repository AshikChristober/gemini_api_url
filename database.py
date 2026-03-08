from supabase import create_client, Client
from dotenv import load_dotenv
import os

load_dotenv()

SUPABASE_URL = os.getenv("SUPABASE_URL")
SUPABASE_KEY = os.getenv("SUPABASE_KEY")

supabase: Client = create_client(SUPABASE_URL, SUPABASE_KEY)

def save_detection_history(user_id: str, url: str, is_phishing: bool, 
                          confidence: int, algorithm: str, reason: str):
    try:
        data = {
            "user_id": user_id,
            "url": url,
            "is_phishing": is_phishing,
            "confidence": confidence,
            "algorithm": algorithm,
            "reason": reason
        }
        response = supabase.table("detection_history").insert(data).execute()
        return response.data
    except Exception as e:
        return None

def get_user_stats(user_id: str):
    try:
        response = supabase.table("detection_history").select("is_phishing").eq("user_id", user_id).execute()
        data = response.data
        
        total = len(data)
        phishing_count = sum(1 for d in data if d["is_phishing"])
        legitimate_count = total - phishing_count
        
        return {
            "total_detections": total,
            "phishing_detected": phishing_count,
            "legitimate_detected": legitimate_count,
            "phishing_percentage": (phishing_count / total * 100) if total > 0 else 0
        }
    except Exception as e:
        return {
            "total_detections": 0,
            "phishing_detected": 0,
            "legitimate_detected": 0,
            "phishing_percentage": 0
        }

def get_user_history(user_id: str, limit: int = 50):
    try:
        response = supabase.table("detection_history").select("*").eq("user_id", user_id).order("created_at", desc=True).limit(limit).execute()
        return response.data
    except Exception as e:
        return []
