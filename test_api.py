import os
from dotenv import load_dotenv
from google import genai

# 1. Load GEMINI_API_KEY from .env
load_dotenv()
api_key = os.getenv("GEMINI_API_KEY")

if not api_key or "your_actual_api_key" in api_key:
    raise SystemExit("ERROR: GEMINI_API_KEY is missing or still has placeholder text in .env")

# 2. Initialize the official Google Gen AI client
client = genai.Client(api_key=api_key)

# 3. Test available free-tier models in order
models_to_test = ["gemini-helium", "gemini-3.5-flash-lite"]

for model_id in models_to_test:
    print(f"\nTesting model: {model_id} ...")
    try:
        interaction = client.interactions.create(
            model=model_id,
            input="Reply with exactly: CyberShield AI connection OK",
            store=False,
        )
        print("SUCCESS:", interaction.output_text.strip())
    except Exception as e:
        print("FAILED:", e)
