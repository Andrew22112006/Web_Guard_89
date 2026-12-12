
import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from io import BytesIO
import json

# Import WebGuard modules
from modules.url_analyzer import analyze_url
from modules.ssl_analyzer import analyze_ssl
from modules.domain_analyzer import analyze_domain
from modules.redirect_analyzer import analyze_redirects
from modules.reputation_checker import check_reputation
from modules.risk_engine import calculate_risk
from modules.report_generator import generate_pdf_report

from database.db import (
    initialize_database,
    save_scan,
    get_scan_history
)


# --------------------------------------------------
# 1. PAGE CONFIGURATION
# --------------------------------------------------

st.set_page_config(
    page_title="WebGuard",
    page_icon="🛡️",
    layout="wide"
)


# --------------------------------------------------
# 2. LOAD CSS
# --------------------------------------------------

def load_css():
    try:
        with open("assets/style.css", "r", encoding="utf-8") as file:
            st.markdown(
                f"<style>{file.read()}</style>",
                unsafe_allow_html=True
            )
    except FileNotFoundError:
        st.warning("CSS file not found. Default styling will be used.")


load_css()


# --------------------------------------------------
# 3. INITIALIZE DATABASE
# --------------------------------------------------

initialize_database()


# --------------------------------------------------
# 4. SIDEBAR NAVIGATION
# --------------------------------------------------



# --------------------------------------------------
# 4. PROFESSIONAL SIDEBAR NAVIGATION
# --------------------------------------------------

st.sidebar.markdown(
    """
    <div class="wg-brand">
        <div class="wg-brand-name">🛡️ WebGuard</div>
        <div class="wg-brand-subtitle">SECURITY INTELLIGENCE</div>
    </div>
    """,
    unsafe_allow_html=True
)

st.sidebar.markdown(
    '<div class="wg-section-title">NAVIGATION</div>',
    unsafe_allow_html=True
)

page = st.sidebar.radio(
    "Navigation",
    [
        "Dashboard",
        "Scan History",
        "About WebGuard"
    ],
    format_func=lambda x: {
        "Dashboard": "⌂   Dashboard",
        "Scan History": "◷   Scan History",
        "About WebGuard": "ⓘ   About WebGuard"
    }[x],
    label_visibility="collapsed"
)

st.sidebar.markdown("---")

st.sidebar.markdown(
    """
    <div class="wg-section-title">OVERVIEW</div>

    <div class="wg-info">
        <div class="wg-info-heading">Website Protection</div>
        <div class="wg-info-description">
            Analyze website security, inspect SSL certificates
            and identify potential risks.
        </div>
    </div>

    <div class="wg-status">
        <span class="wg-status-dot"></span>
        <span>Application running</span>
    </div>

    <div class="wg-footer">
        <div class="wg-footer-name">🛡️ WebGuard</div>
        <div>Version 1.0.0</div>
        <div>Advanced Python Project · 2026</div>
    </div>
    """,
    unsafe_allow_html=True
)


# ==================================================
# 5. DASHBOARD PAGE
# ==================================================

if page == "Dashboard":

    st.title("🛡️ WebGuard")

    st.subheader(
        "Intelligent Website Reliability and Security Assessment"
    )

    st.write(
        "Analyze website URLs and identify potential security risks "
        "using multiple Python-based assessment modules."
    )

    st.divider()

    # Website URL input
    url = st.text_input(
        "Enter Website URL",
        placeholder="https://google.com"
    )

    if st.button("🔍 Analyze Website", type="primary"):

        if not url.strip():

            st.warning("Please enter a website URL.")

        else:

            with st.spinner("Analyzing website..."):
                try:
                    url_result = analyze_url(url)

                    if not url_result["valid"]:
                        st.error(
                            url_result.get("error", "Invalid URL")
                        )
                        st.stop()

                    normalized_url = url_result["normalized_url"]
                    hostname = url_result["hostname"]

                    # 2. SSL Analysis
                    ssl_result = analyze_ssl(hostname)

                    # 3. Domain Analysis
                    domain_result = analyze_domain(hostname)

                    # 4. Redirect Analysis
                    redirect_result = analyze_redirects(
                        normalized_url
                    )

                    # 5. Reputation Analysis
                    reputation_result = check_reputation(
                        normalized_url
                    )

                    # 6. Risk Assessment
                    risk = calculate_risk(
                        url_result,
                        ssl_result,
                        domain_result,
                        redirect_result,
                        reputation_result
                    )

                    # Collect all analysis details
                    details = {
                        "url_analysis": url_result,
                        "ssl_analysis": ssl_result,
                        "domain_analysis": domain_result,
                        "redirect_analysis": redirect_result,
                        "reputation_analysis": reputation_result
                    }

                    # 7. Save scan to database
                    scan_id = save_scan(
                        normalized_url,
                        hostname,
                        risk,
                        details
                    )

                    # 8. Generate PDF report
                    pdf_bytes = generate_pdf_report(
                        normalized_url,
                        hostname,
                        risk,
                        details
                    )
                except Exception as e:
                    st.error(f"An unexpected error occurred: {e}")
                    st.info("Please check the URL and try again.")

            # ------------------------------------------
            # RISK ASSESSMENT
            # ------------------------------------------

            st.success("Website analysis completed!")

            st.divider()
            st.header("📊 Security Overview")
            col1, col2, col3, col4 = st.columns(4)
            col1.metric(
                "Risk Score",
                f'{risk["risk_score"]} / 100'
            )
            col2.metric(
                "Risk Level",
                risk["risk_level"]
            )
            col3.metric(
                "SSL Certificate",
                "Valid" if ssl_result["certificate_valid"] else "Invalid"
            )
            col4.metric(
                "Redirects",
                redirect_result["redirect_count"]
            )
            st.progress(risk["risk_score"] / 100)
                        # ------------------------------------------
            # RISK SCORE GAUGE
            # ------------------------------------------

            fig = go.Figure(
                go.Indicator(
                    mode="gauge+number",
                    value=risk["risk_score"],
                    title={"text": "Website Risk Score"},
                    gauge={
                        "axis": {"range": [0, 100]},
                        "bar": {"color": "#3498DB"},
                        "steps": [
                            {"range": [0, 20], "color": "#2ECC71"},
                            {"range": [20, 50], "color": "#F1C40F"},
                            {"range": [50, 75], "color": "#E67E22"},
                            {"range": [75, 100], "color": "#E74C3C"}
                        ]
                    }
                )
            )

            fig.update_layout(
                height=300,
                margin=dict(t=60, b=20, l=30, r=30)
            )

            st.plotly_chart(fig, use_container_width=True)
                        # ------------------------------------------
            # SECURITY STATUS SUMMARY
            # ------------------------------------------

            st.subheader("🛡️ Security Status Summary")

            if risk["risk_level"] == "Low Risk":
                st.success(
                    "The website has a low risk score. "
                    "No major configured warning indicators were detected."
                )

            elif risk["risk_level"] == "Moderate Risk":
                st.info(
                    "The website has a moderate risk score. "
                    "Review the detected warnings before trusting the website."
                )

            elif risk["risk_level"] == "High Risk":
                st.warning(
                    "The website has a high risk score. "
                    "Multiple warning indicators require attention."
                )

            else:
                st.error(
                    "The website has a critical risk score. "
                    "Avoid sharing sensitive information until it is verified."
                ) 
            st.subheader("⚠️ Risk Assessment Reasons")

            if risk["reasons"]:
                for reason in risk["reasons"]:
                    st.warning(reason)
            else:
                st.success("No configured risk indicators detected.")

            # ------------------------------------------
            # SECURITY RECOMMENDATIONS
            # ------------------------------------------

            st.divider()

            st.header("💡 Security Recommendations")

            recommendations = []

            if not ssl_result["certificate_valid"]:
                recommendations.append(
                    "🔒 Verify the SSL certificate and ensure "
                    "the website has a valid HTTPS certificate."
                )

            if url_result["scheme"] == "http":
                recommendations.append(
                    "🌐 Use HTTPS instead of HTTP to protect "
                    "data exchanged between users and the website."
                )

            if reputation_result["reputation"] == "Suspicious":
                recommendations.append(
                    "🚨 Avoid entering passwords or personal "
                    "information until the website is independently verified."
                )

            if redirect_result["redirect_count"] > 3:
                recommendations.append(
                    "↪️ Investigate the long redirect chain and "
                    "verify every destination."
                )

            if url_result["warnings"]:
                recommendations.append(
                    "🔍 Review URL warnings and verify that "
                    "the website address is legitimate."
                )

            if recommendations:
                for recommendation in recommendations:
                    st.warning(recommendation)
            else:
                st.success(
                    "No configured security recommendations "
                    "were triggered by this scan."
                )

            st.divider()

            # ------------------------------------------
            # URL ANALYSIS
            # ------------------------------------------

            st.header("🔗 URL Analysis")

            st.write("Hostname:", hostname)
            st.write("Scheme:", url_result["scheme"])

            for warning in url_result["warnings"]:
                st.warning(warning)

            st.divider()

            # ------------------------------------------
            # SSL ANALYSIS
            # ------------------------------------------

            st.header("🔒 SSL Certificate Analysis")

            st.write(
                "HTTPS Supported:",
                ssl_result["https_supported"]
            )

            st.write(
                "Certificate Valid:",
                ssl_result["certificate_valid"]
            )

            st.write("Issuer:", ssl_result["issuer"])
            st.write("Expiry Date:", ssl_result["expiry_date"])
            st.write("Days Remaining:", ssl_result["days_remaining"])

            for warning in ssl_result["warnings"]:
                st.warning(warning)

            st.divider()

            # ------------------------------------------
            # DOMAIN ANALYSIS
            # ------------------------------------------

            st.header("🌐 Domain Information")

            for key, value in domain_result.items():

                st.write(
                    f"**{key.replace('_', ' ').title()}:** {value}"
                )

            st.divider()

            # ------------------------------------------
            # REDIRECT ANALYSIS
            # ------------------------------------------

            st.header("↪️ Redirect Analysis")

            st.write(
                "Redirect Count:",
                redirect_result["redirect_count"]
            )

            st.write(
                "Final URL:",
                redirect_result["final_url"]
            )

            for item in redirect_result["redirect_chain"]:

                st.write(
                    f'{item["status_code"]}: '
                    f'{item["from"]} → {item["to"]}'
                )

            for warning in redirect_result["warnings"]:
                st.warning(warning)

            if redirect_result["error"]:
                st.warning(redirect_result["error"])

            st.divider()

            # ------------------------------------------
            # REPUTATION ANALYSIS
            # ------------------------------------------

            st.header("🛡️ Domain Reputation")

            st.write(
                "Reputation:",
                reputation_result["reputation"]
            )

            st.write(
                "Details:",
                reputation_result["message"]
            )

            st.divider()

            # ------------------------------------------
            # PDF REPORT DOWNLOAD
            # ------------------------------------------

            st.header("📄 Security Report")

            st.download_button(
                label="📄 Download PDF Security Report",
                data=pdf_bytes,
                file_name="webguard_report.pdf",
                mime="application/pdf"
            )

            st.caption(
                f"Scan ID: {scan_id}"
            )

            st.divider()

            st.caption(
                "WebGuard provides heuristic assessments. "
                "A low risk score does not guarantee website safety."
            )


# ==================================================
# 6. SCAN HISTORY PAGE
# ==================================================

elif page == "Scan History":

    st.title("📜 Website Scan History")

    st.write(
        "View previously analyzed websites and their risk assessments."
    )

    st.divider()

    history = get_scan_history()

    
    if history:
        df = pd.DataFrame(history)
        total_scans = len(df)
        average_risk = df["risk_score"].mean()
 
        high_risk_scans = df[
            df["risk_level"].isin(["High Risk", "Critical Risk"])
            ].shape[0]
        col1, col2, col3 = st.columns(3)
        col1.metric(
            "Total Scans",
            total_scans
        )
        col2.metric(
            "Average Risk Score",
            f"{average_risk:.1f} / 100"
        )
        col3.metric(
            "High/Critical Risk Scans",
            high_risk_scans
        )
                # ------------------------------------------
        # TOP 5 HIGHEST-RISK WEBSITES
        # ------------------------------------------

        st.divider()

        st.subheader("🚨 Top 5 Highest-Risk Websites")

        top_risky = df.sort_values(
            by="risk_score",
            ascending=False
        ).head(5)

        st.dataframe(
            top_risky[
                [
                    "url",
                    "risk_score",
                    "risk_level",
                    "analyzed_at"
                ]
            ],
            use_container_width=True,
            hide_index=True
        )
                # ------------------------------------------
        # MOST FREQUENTLY SCANNED WEBSITES
        # ------------------------------------------

        st.divider()

        st.subheader("🔁 Most Frequently Scanned Websites")

        scan_frequency = (
            df.groupby("hostname")
            .size()
            .reset_index(name="Total Scans")
            .sort_values(
                by="Total Scans",
                ascending=False
            )
            .head(5)
        )

        st.bar_chart(
            scan_frequency.set_index("hostname"),
            y="Total Scans"
        )

        st.divider()
        st.subheader("📊 Website Risk Score Comparison")
        chart_data = df[["url", "risk_score"]].copy()
        chart_data["url"] = (
            chart_data["url"].astype(str).str.slice(0, 35)
        )
        st.bar_chart(
            chart_data.set_index("url"),
            y="risk_score"
        )
        st.divider()

        st.subheader("🍩 Risk Level Distribution")

        risk_distribution = (
            df["risk_level"]
            .value_counts()
            .reset_index()
        )
        risk_distribution.columns = [
            "Risk Level",
            "Count"
        ]
        fig_pie = px.pie(
            risk_distribution,
            names="Risk Level",
            values="Count",
            hole=0.5,
            title="Distribution of Website Risk Levels"
        )

        st.plotly_chart(
            fig_pie,
            use_container_width=True
        )
        
        # ------------------------------------------
        # HISTORICAL RISK TREND
        # ------------------------------------------

        st.divider()

        st.subheader("📈 Historical Risk Trend")

        trend_df = df.copy()

        trend_df["analyzed_at"] = pd.to_datetime(
            trend_df["analyzed_at"],
            errors="coerce"
        )

        trend_df = trend_df.dropna(
            subset=["analyzed_at"]
        ).sort_values("analyzed_at")

        if not trend_df.empty:

            fig_trend = px.line(
                trend_df,
                x="analyzed_at",
                y="risk_score",
                color="hostname",
                markers=True,
                hover_data=["url", "risk_level"],
                title="Website Risk Scores Over Time"
            )

            fig_trend.update_layout(
                template="plotly_dark",
                xaxis_title="Scan Date",
                yaxis_title="Risk Score",
                yaxis_range=[0, 100]
            )

            st.plotly_chart(
                fig_trend,
                use_container_width=True
            )

        else:
            st.info("No valid scan timestamps available.")

        st.divider()

        st.subheader("🍩 Risk Distribution")

        risk_counts = (
            df["risk_level"]
            .value_counts()
            .reindex(
                ["Low Risk", "Moderate Risk", "High Risk", "Critical Risk"],
                fill_value=0
            )
        )

        risk_distribution = pd.DataFrame({
        "Risk Level": risk_counts.index,
        "Number of Websites": risk_counts.values
    })

    # Remove categories with zero scans
        risk_distribution = risk_distribution[
            risk_distribution["Number of Websites"] > 0
        ]
        fig = px.pie(
            risk_distribution,
            names="Risk Level",
            values="Number of Websites",
            hole=0.55,
            title="Distribution of Website Risk Levels"
        )
        fig.update_traces(
            textposition="inside",
            textinfo="label+percent"
        )
        fig.update_layout(
            template="plotly_dark",
            showlegend=True
        )
        st.plotly_chart(fig, use_container_width=True)
        
        # ------------------------------------------
        # SCAN HISTORY FILTERS
        # ------------------------------------------

        st.divider()
        st.subheader("📜 Previous Website Scans")

        col1, col2 = st.columns(2)

        with col1:
            selected_risk = st.selectbox(
                "Filter by Risk Level",
                [
                    "All",
                    "Low Risk",
                    "Moderate Risk",
                    "High Risk",
                    "Critical Risk"
                ]
            )

        with col2:
            search_query = st.text_input(
                "🔍 Search Website",
                placeholder="Enter website name..."
            )
                # ------------------------------------------
        # DATE RANGE FILTER
        # ------------------------------------------

        st.subheader("📅 Filter by Scan Date")

        date_values = pd.to_datetime(
            df["analyzed_at"],
            errors="coerce"
        ).dropna()

        if not date_values.empty:

            min_date = date_values.min().date()
            max_date = date_values.max().date()

            date_range = st.date_input(
                "Select Date Range",
                value=(min_date, max_date),
                min_value=min_date,
                max_value=max_date
            )

        else:
            date_range = None
            st.info("No valid scan dates available.")

        # Apply filters
        filtered_df = df.copy()

        if selected_risk != "All":
            filtered_df = filtered_df[
                filtered_df["risk_level"] == selected_risk
            ]

        if search_query.strip():
            filtered_df = filtered_df[
                filtered_df["url"].astype(str).str.contains(
                    search_query,
                    case=False,
                    na=False,
                    regex=False
                )
            ]
                # ------------------------------------------
        # APPLY DATE FILTER
        # ------------------------------------------

        if date_range and len(date_range) == 2:

            start_date, end_date = date_range

            filtered_dates = pd.to_datetime(
                filtered_df["analyzed_at"],
                errors="coerce"
            )

            filtered_df = filtered_df[
                filtered_dates.dt.date.between(
                    start_date,
                    end_date
                )
            ]
                # ------------------------------------------
        # COLOR-CODED RISK INDICATORS
        # ------------------------------------------

        def get_risk_indicator(level):

            indicators = {
                "Low Risk": "🟢 Low",
                "Moderate Risk": "🟡 Moderate",
                "High Risk": "🟠 High",
                "Critical Risk": "🔴 Critical"
            }

            return indicators.get(level, "⚪ Unknown")

        filtered_df = filtered_df.copy()

        filtered_df["Risk Indicator"] = (
            filtered_df["risk_level"].apply(get_risk_indicator)
        )

        # Display filtered table
        st.dataframe(
            filtered_df[
                [
                    "id",
                    "url",
                    "hostname",
                    "risk_score",
                    "risk_level",
                    "Risk Indicator",
                    "analyzed_at"
                ]
            ],
            use_container_width=True,
            hide_index=True
        )

        st.caption(
            f"Showing {len(filtered_df)} of {len(df)} scans"
        )
                # ------------------------------------------
        # PREVIOUS SCAN DETAILS VIEWER
        # ------------------------------------------

        st.divider()

        st.subheader("🔎 View Detailed Scan Report")

        if not filtered_df.empty:

            selected_scan_id = st.selectbox(
                "Select a Scan ID",
                filtered_df["id"].tolist()
            )

            selected_scan = filtered_df[
                filtered_df["id"] == selected_scan_id
            ].iloc[0]

            st.write("**Website:**", selected_scan["url"])
            st.write("**Risk Score:**", selected_scan["risk_score"])
            st.write("**Risk Level:**", selected_scan["risk_level"])
            st.write("**Scanned At:**", selected_scan["analyzed_at"])

                        # Retrieve stored technical analysis
            try:
                scan_details = json.loads(selected_scan["details"])

                st.divider()
                st.subheader("📋 Complete Technical Analysis")

                with st.expander("🔗 URL Analysis"):
                    st.json(scan_details["url_analysis"])

                with st.expander("🔒 SSL Certificate Analysis"):
                    st.json(scan_details["ssl_analysis"])

                with st.expander("🌐 Domain Analysis"):
                    st.json(scan_details["domain_analysis"])

                with st.expander("↪️ Redirect Analysis"):
                    st.json(scan_details["redirect_analysis"])

                with st.expander("🛡️ Reputation Analysis"):
                    st.json(scan_details["reputation_analysis"])

            except (ValueError, TypeError, KeyError) as e:
                st.warning(
                    f"Unable to display complete scan details: {e}"
                )

        else:
            st.info("No scans match the selected filters.")

        # CSV Download
        csv_data = filtered_df.to_csv(
            index=False
        ).encode("utf-8")

        st.download_button(
            label="📥 Download Scan History (CSV)",
            data=csv_data,
            file_name="webguard_scan_history.csv",
            mime="text/csv"
        )
                # ------------------------------------------
        # EXCEL DOWNLOAD
        # ------------------------------------------
        excel_buffer = BytesIO()

        filtered_df.to_excel(
            excel_buffer,
            index=False,
            engine="openpyxl"
        )

        st.download_button(
            label="📊 Download Scan History as Excel",
            data=excel_buffer.getvalue(),
            file_name="webguard_scan_history.xlsx",
            mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        )

    else:
        st.info("No previous scans available. Analyze a website first.")


# ==================================================
# 7. ABOUT WEBGUARD PAGE
# ==================================================

elif page == "About WebGuard":

    st.title("ℹ️ About WebGuard")

    st.subheader(
        "Intelligent Website Reliability and Security Assessment System"
    )

    st.write(
        """
        WebGuard is a Python-based website reliability and security
        assessment system designed to identify potential risks
        associated with website URLs.
        """
    )

    st.divider()

    st.header("⚙️ Key Features")

    st.markdown(
        """
        - **URL Analysis:** Identifies suspicious URL patterns.
        - **SSL Analysis:** Checks HTTPS support and certificate validity.
        - **Domain Analysis:** Retrieves domain registration information.
        - **Redirect Analysis:** Examines website redirection chains.
        - **Reputation Checking:** Checks domains against a local demo list.
        - **Risk Assessment:** Calculates a heuristic risk score.
        - **Database Integration:** Stores previous website scans.
        - **PDF Reports:** Generates downloadable security reports.
        """
    )

    st.divider()

    st.header("🧰 Technologies Used")

    st.markdown(
        """
        - Python
        - Streamlit
        - Pandas
        - SQLite
        - Requests
        - Python-WHOIS
        - ReportLab
        """
    )

    st.divider()

    st.header("⚠️ Disclaimer")

    st.info(
        """
        WebGuard is an educational prototype that provides
        heuristic website security assessments.

        It does not guarantee that a website is safe or malicious.
        A domain not listed in its local reputation database
        should not automatically be considered safe.
        """
    )

    st.divider()

    st.caption(
        "WebGuard | Advanced Python Programming Project"
    )
