from google import genai
import json
import re

GEMINI_API_KEY = "AIzaSyCpTl7YTgjZJ8bJPe5YKQwozS8whFbQcP0"
client = genai.Client(api_key=GEMINI_API_KEY)

response = client.models.generate_content(
    model="models/gemma-3-1b-it",
    contents="Output ONLY JSON: {\"is_phishing\": true, \"confidence\": 85, \"reason\": \"Suspicious domain\"}"
)

content = response.text.strip()
json_match = re.search(r'\{.*\}', content, re.DOTALL)

if json_match:
    data = json.loads(json_match.group(0))
    print("✅ JSON Extracted Successfully!")
    print(data)
else:
    print("❌ No JSON found")
