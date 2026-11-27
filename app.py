
import joblib
import pandas as pd
import streamlit as st

from feature_extraction import extract_features

st.set_page_config(
    page_title="PhishGuard AI",
    page_icon="🛡️",
    layout="wide"
)


@st.cache_resource
def load_model():
    return joblib.load("models/best_model.joblib")


bundle = load_model()
model = bundle["model"]

st.title("🛡️ PhishGuard AI")

st.subheader(
    "Machine Learning Based Phishing Website Detection"
)

st.caption(
    "MCA Final-Year PBL Project"
)

scanner, performance, history = st.tabs([
    "URL Scanner",
    "Model Performance",
    "Prediction History"
])

if "history" not in st.session_state:
    st.session_state.history = []

with scanner:

    st.header("Website URL Scanner")

    with st.form("scanner_form"):

        url = st.text_input(
            "Enter website URL",
            placeholder="https://example.com"
        )

        submitted = st.form_submit_button(
            "Analyze Website",
            type="primary",
            use_container_width=True
        )

    if submitted:

        if not url.strip():

            st.warning("Please enter a website URL.")

        else:

            try:

                features = extract_features(url)

                input_df = pd.DataFrame([features])

                input_df = input_df[
                    bundle["feature_names"]
                ]

                prediction = int(
                    model.predict(input_df)[0]
                )

                positive_index = list(
                    model.classes_
                ).index(1)

                phishing_probability = (
                    model.predict_proba(input_df)
                    [0][positive_index]
                )

                prediction_text = (
                    bundle["label_mapping"][prediction]
                )

                if prediction == 1:

                    st.error("Potentially Phishing")

                else:

                    st.success("Likely Legitimate")

                col1, col2, col3 = st.columns(3)

                col1.metric(
                    "Phishing Probability",
                    f"{phishing_probability:.2%}"
                )

                col2.metric(
                    "Legitimate Probability",
                    f"{1-phishing_probability:.2%}"
                )

                col3.metric(
                    "Selected Model",
                    bundle["model_name"]
                )

                st.progress(
                    float(phishing_probability)
                )

                with st.expander("Extracted URL Features"):

                    st.dataframe(
                        pd.DataFrame(
                            features.items(),
                            columns=["Feature", "Value"]
                        ),
                        use_container_width=True
                    )

                st.session_state.history.append({
                    "URL": url,
                    "Prediction": prediction_text,
                    "Phishing Probability": (
                        f"{phishing_probability:.2%}"
                    )
                })

            except ValueError as error:

                st.error(str(error))

    st.info(
        "The application analyzes URL characteristics "
        "without visiting the website. Predictions "
        "do not guarantee website safety."
    )

with performance:

    st.header("Model Performance")

    metrics = bundle["metrics"]

    st.write(
        "Selected Model:",
        bundle["model_name"]
    )

    c1, c2, c3, c4 = st.columns(4)

    c1.metric(
        "Accuracy",
        f"{metrics['Accuracy']:.2%}"
    )

    c2.metric(
        "Precision",
        f"{metrics['Precision']:.2%}"
    )

    c3.metric(
        "Recall",
        f"{metrics['Recall']:.2%}"
    )

    c4.metric(
        "F1 Score",
        f"{metrics['F1 Score']:.2%}"
    )

    st.subheader("Model Comparison")

    comparison = pd.read_csv(
        "results/test_model_comparison.csv"
    )

    st.dataframe(
        comparison,
        use_container_width=True
    )

    st.bar_chart(
        comparison.set_index("Model")[
            ["Accuracy", "Precision", "Recall", "F1 Score"]
        ]
    )

    st.subheader("Confusion Matrix")

    st.image(
        "results/graphs/best_model_confusion_matrix.png"
    )

    st.subheader("ROC Curves")

    st.image(
        "results/graphs/roc_curves.png"
    )

with history:

    st.header("Prediction History")

    if st.session_state.history:

        history_df = pd.DataFrame(
            st.session_state.history
        )

        st.dataframe(
            history_df,
            use_container_width=True
        )

        st.download_button(
            "Download Prediction History",
            history_df.to_csv(index=False),
            "prediction_history.csv",
            "text/csv"
        )

        if st.button("Clear History"):

            st.session_state.history = []
            st.rerun()

    else:

        st.info("No predictions made yet.")
