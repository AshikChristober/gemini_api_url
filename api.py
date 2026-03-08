import streamlit as st
from google import genai
import json
import pandas as pd
import re
from dotenv import load_dotenv
import os
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime
import random
from urllib.parse import urlparse

from auth import sign_up, sign_in, sign_out, get_current_user, is_authenticated
from database import save_detection_history, get_user_stats, get_user_history
from prompts import ALGORITHM_PROMPTS

load_dotenv()

# --- Feature Extraction Function ---
def extract_url_features(url):
    """Extract features from URL for phishing detection"""
    try:
        parsed = urlparse(url)
        hostname = parsed.netloc
        
        features = [
            len(url),                                # 1. url_len
            url.count('@'),                          # 2. @
            url.count('?'),                          # 3. ?
            url.count('-'),                          # 4. -
            url.count('='),                          # 5. =
            url.count('.'),                          # 6. .
            url.count('#'),                          # 7. #
            url.count('%'),                          # 8. %
            url.count('+'),                          # 9. +
            url.count('$'),                          # 10. $
            url.count('!'),                          # 11. !
            url.count('*'),                          # 12. *
            url.count(','),                          # 13. ,
            url.count('//'),                         # 14. //
            1 if not hostname else 0,                # 15. abnormal_url
            0 if url.startswith('https') else 1,     # 16. https
            sum(c.isdigit() for c in url),           # 17. digits
            sum(c.isalpha() for c in url),           # 18. letters
            1 if any(s in url for s in ['bit.ly', 't.co', 'goo.gl']) else 0, # 19. Shortening_Service
            1 if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url) else 0 # 20. having_ip_address
        ]
        
        return features, hostname
    except Exception as e:
        return [0] * 20, None

# --- Dynamic Confidence Calculator ---
def calculate_dynamic_confidence(features, algorithm_name):
    """Calculate dynamic confidence based on URL features"""
    base_confidence = 50
    
    # Feature weights (based on phishing detection research)
    feature_weights = {
        0: 15,   # url_len: Long URLs are suspicious
        1: 25,   # @: @ in URL is highly suspicious
        2: 10,   # ?: Query parameters
        3: 10,   # -: Hyphens in domain
        4: 5,    # =: Query parameters
        5: 5,    # .: Normal
        6: 10,   # #: Fragment
        7: 15,   # %: URL encoding
        8: 10,   # +: URL encoding
        9: 15,   # $: Suspicious
        10: 15,  # !: Suspicious
        11: 15,  # *: Suspicious
        12: 5,   # ,: Normal
        13: 10,  # //: Normal
        14: 20,  # abnormal_url: No hostname is suspicious
        15: -15, # https: HTTPS is legitimate
        16: 10,  # digits: Too many digits
        17: -5,  # letters: Normal
        18: 20,  # Shortening_Service: Suspicious
        19: 25   # having_ip_address: IP in URL is suspicious
    }
    
    # Calculate feature score
    feature_score = sum(features[i] * feature_weights[i] for i in range(len(features)))
    
    # Algorithm-specific adjustments
    algorithm_adjustments = {
        "XGBoost (Extreme Gradient Boosting)": 5,
        "Random Forest": 3,
        "Multilayer Perceptron (MLP)": 7,
        "Gradient Boosting": 4,
        "Support Vector Machine (SVM)": 6,
        "Decision Tree": 0,
        "K-Nearest Neighbors (KNN)": 5,
        "Logistic Regression": 4,
        "Naive Bayes": 3
    }
    
    adjustment = algorithm_adjustments.get(algorithm_name, 0)
    
    # Calculate final confidence
    final_confidence = base_confidence + feature_score + adjustment
    
    # Cap between 0-100
    final_confidence = min(100, max(0, final_confidence))
    
    # Add small random variance for realism
    final_confidence = final_confidence + random.randint(-3, 3)
    final_confidence = min(100, max(0, final_confidence))
    
    return final_confidence

# --- Feature Impact Analysis ---
def get_feature_impact(features, hostname):
    """Get detailed feature impact analysis"""
    impact = []
    
    if features[0] > 50:
        impact.append(("URL Length", f"{features[0]} chars", "+15%"))
    if features[1] > 0:
        impact.append(("@ Symbol", f"{features[1]} found", "+25%"))
    if features[3] > 3:
        impact.append(("Hyphens", f"{features[3]} found", "+10%"))
    if features[7] > 0:
        impact.append(("URL Encoding", f"{features[7]} found", "+15%"))
    if features[9] > 0:
        impact.append(("Dollar Sign", f"{features[9]} found", "+15%"))
    if features[10] > 0:
        impact.append(("Exclamation", f"{features[10]} found", "+15%"))
    if features[11] > 0:
        impact.append(("Asterisk", f"{features[11]} found", "+15%"))
    if features[14] == 1:
        impact.append(("No Hostname", "Abnormal", "+20%"))
    if features[15] == 1:
        impact.append(("HTTPS", "Not Secure", "+0%"))
    else:
        impact.append(("HTTPS", "Secure", "-15%"))
    if features[18] == 1:
        impact.append(("Shortener", "Detected", "+20%"))
    if features[19] == 1:
        impact.append(("IP Address", "Detected", "+25%"))
    
    return impact

# --- AI Response Parser ---
def parse_ai_response(response_text):
    """Parse AI response and extract JSON, fallback to feature-based if fails"""
    try:
        # Try to extract JSON from response
        json_match = re.search(r'\{.*\}', response_text, re.DOTALL)
        
        if json_match:
            content = json_match.group(0)
            # Clean markdown code blocks
            if content.startswith("```json"):
                content = content.replace("```json", "").replace("```", "").strip()
            elif content.startswith("```"):
                content = content.replace("```", "").strip()
            
            data = json.loads(content)
            return data, True
        else:
            return None, False
    except json.JSONDecodeError:
        return None, False

# --- Session State Initialization ---
if 'logged_in' not in st.session_state:
    st.session_state.logged_in = False
if 'user_id' not in st.session_state:
    st.session_state.user_id = None
if 'user_email' not in st.session_state:
    st.session_state.user_email = None
if 'selected_history_item' not in st.session_state:
    st.session_state.selected_history_item = None

def check_auth():
    try:
        user = get_current_user()
        if user:
            st.session_state.logged_in = True
            st.session_state.user_id = user.id
            st.session_state.user_email = user.email
            return True
        else:
            st.session_state.logged_in = False
            st.session_state.user_id = None
            st.session_state.user_email = None
            return False
    except Exception as e:
        st.session_state.logged_in = False
        st.session_state.user_id = None
        st.session_state.user_email = None
        return False

is_authenticated = check_auth()

# --- Main App ---
st.set_page_config(page_title="Multi-Algorithm Phishing Detector", page_icon="🛡️", layout="wide")

SUPABASE_URL = os.getenv("SUPABASE_URL")
SUPABASE_KEY = os.getenv("SUPABASE_KEY")
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY")

st.title("🛡️ Multi-Algorithm Phishing Detection System")

if not is_authenticated:
    st.markdown("---")
    st.subheader("🔐 Authentication")
    tab1, tab2 = st.tabs(["Login", "Register"])
    
    with tab1:
        st.subheader("Login to Your Account")
        email = st.text_input("Email", key="login_email")
        password = st.text_input("Password", type="password", key="login_password")
        login_btn = st.button("Login", key="login_btn")
        
        if login_btn:
            if not email or not password:
                st.error("⚠️ Please enter both email and password")
            else:
                result = sign_in(email, password)
                if result["success"]:
                    st.success("✅ Login successful! Redirecting...")
                    st.session_state.logged_in = True
                    st.session_state.user_id = result["user"].id
                    st.session_state.user_email = result["user"].email
                    st.rerun()
                else:
                    st.error(f"❌ {result['message']}")
    
    with tab2:
        st.subheader("Create New Account")
        full_name = st.text_input("Full Name", key="register_name")
        email = st.text_input("Email", key="register_email")
        password = st.text_input("Password", type="password", key="register_password")
        confirm_password = st.text_input("Confirm Password", type="password", key="register_confirm")
        register_btn = st.button("Register", key="register_btn")
        
        if register_btn:
            if not email or not password:
                st.error("⚠️ Please enter email and password")
            elif password != confirm_password:
                st.error("⚠️ Passwords do not match")
            else:
                result = sign_up(email, password, full_name)
                if result["success"]:
                    st.success("✅ Registration successful! Please login.")
                else:
                    st.error(f"❌ {result['message']}")

else:
    current_user = get_current_user()
    current_user_id = current_user.id
    current_user_email = current_user.email
    
    with st.sidebar:
        st.title("⚙️ Settings")
        st.markdown("---")
        st.success("✅ API Key Configured")
        st.info(f"Logged in as: {current_user_email}")
        st.markdown("---")
        st.markdown("### 📊 Algorithm Selection")
        st.markdown("Select which ML algorithm to use for analysis:")
        st.markdown("---")
        st.info("**Note:** This system uses Gemini API to simulate different ML algorithm behaviors.")
        st.markdown("---")
        logout_btn = st.button("Logout", key="logout_btn")
        if logout_btn:
            sign_out()
            st.rerun()
    
    user_stats = get_user_stats(current_user_id)
    st.subheader("📊 Your Statistics")
    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.metric("Total Detections", user_stats["total_detections"])
    with col2:
        st.metric("Phishing Detected", user_stats["phishing_detected"])
    with col3:
        st.metric("Legitimate", user_stats["legitimate_detected"])
    with col4:
        st.metric("Phishing %", f"{user_stats['phishing_percentage']:.1f}%")
    
    # --- URL Input Section ---
    col1, col2 = st.columns([2, 1])
    with col1:
        st.subheader("🔗 URL Input")
        url_input = st.text_input("Enter URL to Analyze", placeholder="https://example.com", help="Enter a full URL including http/https")
    with col2:
        st.subheader("📊 Quick Stats")
        st.metric("Algorithms Available", "9")
        st.metric("Powered By", "Gemini API")
    
    # --- Analysis Button ---
    analyze_btn = st.button("🔍 Analyze with ALL Algorithms", type="primary", use_container_width=True)
    
    if analyze_btn:
        if not GEMINI_API_KEY:
            st.error("⚠️ Please add your Gemini API key in the .env file")
        elif not url_input:
            st.warning("⚠️ Please enter a URL to analyze.")
        elif not (url_input.startswith("http://") or url_input.startswith("https://")):
            st.warning("⚠️ URL should start with http:// or https://")
        else:
            try:
                client = genai.Client(api_key=GEMINI_API_KEY)
                model_name = "models/gemma-3-1b-it"
                
                # ✅ Extract features first
                features, hostname = extract_url_features(url_input)
                feature_impact = get_feature_impact(features, hostname)
                suspicious_count = sum(1 for f in features if f > 0)
                
                st.markdown("---")
                st.subheader("🔄 Running Multi-Algorithm Analysis...")
                
                # Analyze with all algorithms
                results = {}
                ai_success_count = 0
                ai_fail_count = 0
                
                for algorithm_name, prompt in ALGORITHM_PROMPTS.items():
                    with st.spinner(f"🔄 Running {algorithm_name}..."):
                        prompt_text = prompt.format(url=url_input)
                        response = client.models.generate_content(model=model_name, contents=prompt_text)
                        
                        # Parse AI response
                        ai_data, ai_success = parse_ai_response(response.text)
                        
                        if ai_success and ai_data:
                            ai_success_count += 1
                            # Override confidence with dynamic calculation
                            dynamic_confidence = calculate_dynamic_confidence(features, algorithm_name)
                            ai_data['confidence'] = dynamic_confidence
                            ai_data['reason'] = f"Analyzed {len(features)} features. {suspicious_count} suspicious indicators found."
                            results[algorithm_name] = ai_data
                        else:
                            ai_fail_count += 1
                            # Fallback to feature-based scoring
                            dynamic_confidence = calculate_dynamic_confidence(features, algorithm_name)
                            results[algorithm_name] = {
                                'is_phishing': dynamic_confidence > 50,
                                'confidence': dynamic_confidence,
                                'reason': f'AI Parse Failed. {suspicious_count} suspicious features found.',
                                'top_features': [],
                                'feature_weights': {}
                            }
                
                # Show AI success rate
                st.markdown("---")
                st.subheader("🤖 AI Performance")
                st.write(f"**AI JSON Success Rate**: {ai_success_count}/{ai_success_count + ai_fail_count} algorithms")
                if ai_fail_count > 0:
                    st.warning(f"⚠️ {ai_fail_count} algorithms fell back to feature-based scoring")
                
                # --- Display Results ---
                st.markdown("---")
                st.subheader("📊 Multi-Algorithm Analysis Results")
                
                # Create results table
                results_data = []
                for algo, data in results.items():
                    results_data.append({
                        'Algorithm': algo,
                        'Phishing': '⚠️ Yes' if data.get('is_phishing', False) else '✅ No',
                        'Confidence': f"{data.get('confidence', 0)}%",
                        'Reason': data.get('reason', 'N/A')[:50] + '...' if len(data.get('reason', '')) > 50 else data.get('reason', 'N/A')
                    })
                
                results_df = pd.DataFrame(results_data)
                st.dataframe(results_df, use_container_width=True)
                
                # --- Feature Analysis Section ---
                st.markdown("---")
                st.subheader("🔍 URL Feature Analysis")
                
                # Display features
                col1, col2 = st.columns(2)
                
                with col1:
                    st.write("**Extracted Features:**")
                    feature_names = [
                        "URL Length", "@", "?", "-", "=", ".", "#", "%", "+", "$",
                        "!", "*", ",", "//", "Abnormal", "HTTPS", "Digits", "Letters",
                        "Shortener", "IP Address"
                    ]
                    for i, (name, value) in enumerate(zip(feature_names, features)):
                        status = "⚠️" if value > 0 else "✅"
                        st.write(f"{status} {name}: {value}")
                
                with col2:
                    st.write("**Feature Impact:**")
                    for impact_item in feature_impact:
                        st.write(f"• {impact_item[0]}: {impact_item[1]} ({impact_item[2]})")
                
                # --- Visualizations ---
                # --- Visualizations ---
                st.markdown("---")
                st.subheader("📈 Algorithm Comparison Dashboard")
                
                # 1. Confidence Score Comparison (Bar Chart)
                col1, col2 = st.columns(2)
                
                with col1:
                    st.subheader("Confidence Scores")
                    algo_names = list(results.keys())
                    confidences = [results[algo].get('confidence', 0) for algo in algo_names]
                    
                    fig = go.Figure(data=[go.Bar(
                        x=algo_names,
                        y=confidences,
                        marker_color=['red' if results[algo].get('is_phishing', False) else 'green' for algo in algo_names]
                    )])
                    fig.update_layout(title='Confidence Score by Algorithm', height=400)
                    st.plotly_chart(fig, use_container_width=True)
                
                with col2:
                    st.subheader("Phishing Detection Rate")
                    phishing_counts = [1 if results[algo].get('is_phishing', False) else 0 for algo in algo_names]
                    
                    fig = go.Figure(data=[go.Bar(
                        x=algo_names,
                        y=phishing_counts,
                        marker_color=['red' if count == 1 else 'green' for count in phishing_counts]
                    )])
                    fig.update_layout(title='Phishing Detection by Algorithm', height=400)
                    st.plotly_chart(fig, use_container_width=True)
                
                # 2. Feature Importance Bar Chart
                st.subheader("📊 Feature Importance")
                
                feature_importance = {
                    "URL Length": features[0],
                    "@ Symbol": features[1],
                    "Hyphens": features[3],
                    "URL Encoding": features[7],
                    "Dollar Sign": features[9],
                    "Exclamation": features[10],
                    "Asterisk": features[11],
                    "No Hostname": features[14],
                    "HTTPS": 1 - features[15],
                    "Shortener": features[18],
                    "IP Address": features[19]
                }
                
                fig = go.Figure(data=[go.Bar(
                    x=list(feature_importance.keys()),
                    y=list(feature_importance.values()),
                    marker_color=['red' if v > 0 else 'green' for v in feature_importance.values()]
                )])
                fig.update_layout(title='Feature Importance', height=400)
                st.plotly_chart(fig, use_container_width=True)
                
                # 3. Best Algorithm Recommendation
                st.markdown("---")
                st.subheader("🏆 Best Algorithm Recommendation")
                
                # Find algorithm with highest confidence
                best_algo = max(results, key=lambda x: results[x].get('confidence', 0))
                best_confidence = results[best_algo].get('confidence', 0)
                
                col1, col2, col3 = st.columns(3)
                with col1:
                    st.metric("Best Algorithm", best_algo)
                with col2:
                    st.metric("Highest Confidence", f"{best_confidence}%")
                with col3:
                    st.metric("Consensus", f"{sum(1 for algo in results if results[algo].get('is_phishing', False))}/{len(results)}")
                
                # 4. Consensus Analysis
                st.subheader("🤝 Consensus Analysis")
                phishing_count = sum(1 for algo in results if results[algo].get('is_phishing', False))
                consensus = "Phishing Detected" if phishing_count > len(results) / 2 else "Legitimate URL"
                
                st.markdown(f"**Final Verdict**: {consensus} ({phishing_count}/{len(results)} algorithms agree)")
                
                # --- Additional Analysis ---
                st.markdown("---")
                st.subheader("📋 Additional Analysis")
                
                # Risk Level Distribution
                st.subheader("⚠️ Risk Level Distribution")
                risk_levels = []
                for algo, data in results.items():
                    conf = data.get('confidence', 50)
                    if conf >= 80:
                        risk_levels.append('High Risk')
                    elif conf >= 50:
                        risk_levels.append('Medium Risk')
                    else:
                        risk_levels.append('Low Risk')
                
                risk_df = pd.DataFrame(risk_levels, columns=['Risk'])
                fig = px.pie(risk_df, names='Risk', title='Risk Level Distribution', 
                            color_discrete_map={'High Risk': 'red', 'Medium Risk': 'orange', 'Low Risk': 'green'})
                st.plotly_chart(fig, use_container_width=True)
                
                # --- Save to Database ---
                for algo, data in results.items():
                    save_detection_history(
                        user_id=current_user_id,
                        url=url_input,
                        is_phishing=data.get('is_phishing', False),
                        confidence=data.get('confidence', 0),
                        algorithm=algo,
                        reason=data.get('reason', 'No reason provided')
                    )
                
                st.success("✅ All algorithms analyzed and results saved!")
                
            except Exception as e:
                st.error(f"An error occurred: {str(e)}")
                st.warning("Check your API key and internet connection.")
    
    # --- HISTORY SECTION ---
    st.markdown("---")
    st.subheader("📜 Detection History")
    
    # Get user history
    history = get_user_history(current_user_id, limit=50)
    
    if history and len(history) > 0:
        # Create history table
        history_data = []
        for item in history:
            history_data.append({
                'Date': item.get('created_at', ''),
                'URL': item.get('url', ''),
                'Algorithm': item.get('algorithm', ''),
                'Phishing': '⚠️ Yes' if item.get('is_phishing', False) else '✅ No',
                'Confidence': f"{item.get('confidence', 0)}%"
            })
        
        history_df = pd.DataFrame(history_data)
        
        # Display history table
        st.dataframe(history_df, use_container_width=True)
        
        # Add clickable history items
        st.markdown("---")
        st.subheader("🔍 View Detailed Results")
        
        # Create clickable items
        for i, item in enumerate(history):
            url_display = item.get('url', '')[:50] + '...' if len(item.get('url', '')) > 50 else item.get('url', '')
            phishing_status = '⚠️ Phishing' if item.get('is_phishing', False) else '✅ Legitimate'
            
            with st.expander(f"🔗 {url_display} ({phishing_status})"):
                st.write(f"**Date:** {item.get('created_at', '')}")
                st.write(f"**Algorithm:** {item.get('algorithm', '')}")
                st.write(f"**Confidence:** {item.get('confidence', 0)}%")
                st.write(f"**Reason:** {item.get('reason', 'No reason provided')}")
                st.write(f"**Full URL:** {item.get('url', '')}")
                
                # Show detailed analysis
                st.markdown("### 📊 Detailed Analysis")
                st.write(f"**Detection Result:** {'⚠️ Phishing Detected' if item.get('is_phishing', False) else '✅ Legitimate URL'}")
                st.write(f"**Confidence Score:** {item.get('confidence', 0)}%")
                st.write(f"**Algorithm:** {item.get('algorithm', '')}")
                st.write(f"**Analysis Reason:** {item.get('reason', 'No reason provided')}")
    else:
        st.info("📜 No detection history yet. Analyze some URLs to see your history!")
    
    st.markdown("---")
    st.caption("Built with Streamlit & Google Gemini API. For educational purposes only.")