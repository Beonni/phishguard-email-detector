import os
import base64
import json
import re
import requests
from flask import Flask, request, jsonify, render_template
from dotenv import load_dotenv
from google import genai

# ==========================================
# 🔧 1. 載入設定 (修正路徑問題)
# ==========================================
basedir = os.path.abspath(os.path.dirname(__file__))
load_dotenv(os.path.join(basedir, '.env'))

# --- 這裡就是妳要的 ✅ 提示，我加回來了 ---
print("\n" + "="*30)
print(f"DEBUG - Gemini Key: {'✅ 已讀取' if os.getenv('GEMINI_API_KEY') else '❌ 未讀取'}")
print(f"DEBUG - VT Key: {'✅ 已讀取' if os.getenv('VT_API_KEY') else '❌ 未讀取'}")
print("="*30 + "\n")

app = Flask(__name__, static_folder='static', template_folder='templates')

# 初始化 Gemini Client
client = genai.Client(api_key=os.getenv("GEMINI_API_KEY"))
VT_API_KEY = os.getenv("VT_API_KEY")

@app.route('/')
def index():
    return render_template('index.html')

# ==========================================
# 🧠 AI 模組：Gemini 分析 (維持雙語邏輯)
# ==========================================
def analyze_content_with_gemini(subject, sender, body):
    if not any([subject, sender, body]):
        return {"risk_score": 0, "indicators": []}

    prompt = f"""
    你現在是資安分析師。請分析此郵件風險並以 JSON 格式回傳。
    要求：indicators 列表中的每一項都必須是中英雙語對照 (格式：中文 / English)。
    內容：{subject} {sender} {body}
    JSON 格式範例：{{"risk_score": 80, "indicators": ["偵測到急迫性語氣 / Urgent tone detected"]}}
    """
    
    model_list = ["models/gemini-2.0-flash", "models/gemini-1.5-flash"]
    for model_id in model_list:
        try:
            response = client.models.generate_content(model=model_id, contents=prompt)
            raw_text = response.text.strip()
            match = re.search(r"\{.*\}", raw_text, re.DOTALL)
            if match:
                res = json.loads(match.group())
                res["risk_score"] = int(res.get("risk_score", 0))
                return res
        except Exception as e:
            # 偵錯用，會在 CMD 印出為什麼 AI 連不上
            print(f"❌ AI 呼叫錯誤 ({model_id}): {e}")
            continue
            
    return {"risk_score": 0, "indicators": ["AI 暫時無法連線 / AI Connection Error"]}

# ==========================================
# 📏 規則模組：本地特徵掃描 (維持雙語與品牌偵測)
# ==========================================
def detect_local_rules(subject, sender, body, url):
    score = 0
    inds = []
    text = f"{subject} {body} {url}".lower()
    
    # 1. 常見釣魚關鍵字
    phish_keywords = ["urgent", "verify", "password", "立即", "中獎", "退稅", "帳戶凍結"]
    for k in phish_keywords:
        if k in text:
            score = max(score, 40)
            inds.append(f"偵測到釣魚關鍵字: {k} / Phishing keyword detected: {k}")
            
    # 2. HTTP 非加密連結偵測
    if url and "http://" in url:
        score = max(score, 30)
        inds.append("使用非加密連結 (HTTP) / Unencrypted connection (HTTP)")

    # 3. 🛡️ 知名品牌偽裝偵測 (鎖定 Netflix, WellsFargo 等)
    bank_keywords = ["wellsfargo", "apple", "chase", "paypal", "google", "bank", "netflix"]
    if url:
        target_url = url.lower()
        for brand in bank_keywords:
            if brand in target_url and f"{brand}.com" not in target_url:
                score = max(score, 85) 
                inds.append(f"網址疑似偽裝成知名機構 ({brand}) / URL spoofing target: {brand}")

    return score, inds

# ==========================================
# 🛡️ 情報模組：VirusTotal (維持雙語)
# ==========================================
def check_url_virustotal(url):
    if not url:
        return {"score": 0, "detail": "無連結 / No URL"}
    try:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        response = requests.get(endpoint, headers={"x-apikey": VT_API_KEY})
        
        if response.status_code == 200:
            malicious = response.json()["data"]["attributes"]["last_analysis_stats"].get("malicious", 0)
            score = 100 if malicious > 0 else 0
            return {"score": score, "detail": f"VirusTotal: {malicious} 家引擎報毒 / {malicious} engines flagged"}
        return {"score": 0, "detail": "VT 資料庫查無紀錄 / No record in VT database"}
    except:
        return {"score": 0, "detail": "VT 連線異常 / VT Connection Error"}

# ==========================================
# 🔥 API 路由：整合分析 (維持 60/30 門檻與雙語建議)
# ==========================================
@app.route('/api/analyze', methods=['POST'])
def full_analysis():
    data = request.json
    ai_res = analyze_content_with_gemini(data.get("subject"), data.get("sender"), data.get("body"))
    rule_score, rule_inds = detect_local_rules(data.get("subject"), data.get("sender"), data.get("body"), data.get("url"))
    vt_res = check_url_virustotal(data.get("url"))

    final_score = max(ai_res["risk_score"], rule_score, vt_res["score"])

    if final_score >= 60: 
        level = "高風險 / High Risk"
        pred = "⚠️ 偵測到嚴重威脅 / Threat Detected"
        color = "#ef4444"
        rec = "<b>建議：</b>立即刪除此郵件，切勿點擊連結。 / <b>Action:</b> Delete immediately. Do not click links."
    elif final_score >= 30: 
        level = "中風險 / Medium Risk"
        pred = "⚠️ 疑似釣魚行為 / Potential Phishing"
        color = "#f59e0b"
        rec = "<b>建議：</b>請務必核實寄件者身分。 / <b>Action:</b> Verify sender identity."
    else:
        level = "低風險 / Low Risk"
        pred = "✅ 目前狀態安全 / Likely Safe"
        color = "#22c55e"
        rec = "<b>建議：</b>保持警覺。 / <b>Action:</b> Remain vigilant."

    return jsonify({
        "score": final_score,
        "level": level,
        "prediction": pred,
        "color": color,
        "indicators": ai_res.get("indicators", []) + rule_inds + [vt_res["detail"]],
        "recommendation": rec
    })

if __name__ == '__main__':
    app.run(debug=True, port=5000)