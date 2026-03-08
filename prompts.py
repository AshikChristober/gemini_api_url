ALGORITHM_PROMPTS = {
    "XGBoost (Extreme Gradient Boosting)": """
    You are an XGBoost classifier analyzing a URL for phishing.
    Output ONLY a valid JSON object with NO other text.
    Keys: is_phishing (boolean), confidence (0-100), reason (string), top_features (list), feature_weights (object)
    URL to analyze: {url}
    """,
    
    "Random Forest": """
    You are a Random Forest classifier analyzing a URL for phishing.
    Output ONLY a valid JSON object with NO other text.
    Keys: is_phishing (boolean), confidence (0-100), reason (string), voting_trees (list), ensemble_score (number)
    URL to analyze: {url}
    """,
    
    "Multilayer Perceptron (MLP)": """
    You are a Multilayer Perceptron (Neural Network) analyzing a URL for phishing.
    Output ONLY a valid JSON object with NO other text.
    Keys: is_phishing (boolean), confidence (0-100), reason (string), hidden_layer_patterns (list), activation_scores (object)
    URL to analyze: {url}
    """,
    
    "Gradient Boosting": """
    You are a Gradient Boosting classifier analyzing a URL for phishing.
    Output ONLY a valid JSON object with NO other text.
    Keys: is_phishing (boolean), confidence (0-100), reason (string), boosting_iterations (number), error_reduction (number)
    URL to analyze: {url}
    """,
    
    "Support Vector Machine (SVM)": """
    You are a Support Vector Machine analyzing a URL for phishing.
    Output ONLY a valid JSON object with NO other text.
    Keys: is_phishing (boolean), confidence (0-100), reason (string), decision_boundary_distance (number), support_features (list)
    URL to analyze: {url}
    """,
    
    "Decision Tree": """
    You are a Decision Tree classifier analyzing a URL for phishing.
    Output ONLY a valid JSON object with NO other text.
    Keys: is_phishing (boolean), confidence (0-100), reason (string), decision_path (list), tree_depth (number)
    URL to analyze: {url}
    """,
    
    "K-Nearest Neighbors (KNN)": """
    You are a K-Nearest Neighbors classifier analyzing a URL for phishing.
    Output ONLY a valid JSON object with NO other text.
    Keys: is_phishing (boolean), confidence (0-100), reason (string), nearest_neighbors (list), similarity_scores (list)
    URL to analyze: {url}
    """,
    
    "Logistic Regression": """
    You are a Logistic Regression classifier analyzing a URL for phishing.
    Output ONLY a valid JSON object with NO other text.
    Keys: is_phishing (boolean), confidence (0-100), reason (string), probability_score (number), log_odds (number)
    URL to analyze: {url}
    """,
    
    "Naive Bayes": """
    You are a Naive Bayes classifier analyzing a URL for phishing.
    Output ONLY a valid JSON object with NO other text.
    Keys: is_phishing (boolean), confidence (0-100), reason (string), prior_probability (number), likelihood_scores (object)
    URL to analyze: {url}
    """
}
