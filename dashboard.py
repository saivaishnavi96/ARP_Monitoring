import streamlit as st
import pandas as pd
import os
from streamlit_autorefresh import st_autorefresh

# -----------------------------------
# PAGE CONFIGURATION
# -----------------------------------

st.set_page_config(
    page_title="ARP Monitoring System",
    page_icon="🌐",
    layout="wide"
)

# -----------------------------------
# AUTOMATIC REFRESH EVERY 3 SECONDS
# -----------------------------------

st_autorefresh(
    interval=3000,
    limit=None,
    key="arp_dashboard_refresh"
)

# -----------------------------------
# DASHBOARD HEADER
# -----------------------------------

st.title("🌐 Catching ARP Broadcasts in the Wild")
st.subheader("Live ARP Traffic Monitoring Dashboard")

st.markdown("---")

CSV_FILE = "arp_data.csv"

# -----------------------------------
# LOAD CAPTURED ARP DATA
# -----------------------------------

if os.path.exists(CSV_FILE):

    try:
        df = pd.read_csv(CSV_FILE)

        # Handle empty CSV
        if df.empty:
            st.info("Waiting for ARP packets...")
            st.stop()

        # -----------------------------------
        # DATA ANALYSIS
        # -----------------------------------

        total = len(df)

        requests = len(
            df[df["Packet Type"] == "Request"]
        )

        replies = len(
            df[df["Packet Type"] == "Reply"]
        )

        alerts = df[
            df["Alert"].notna() &
            (df["Alert"].astype(str).str.strip() != "")
        ]

        # -----------------------------------
        # DASHBOARD METRICS
        # -----------------------------------

        col1, col2, col3, col4 = st.columns(4)

        col1.metric(
            "Total ARP Packets",
            total
        )

        col2.metric(
            "ARP Requests",
            requests
        )

        col3.metric(
            "ARP Replies",
            replies
        )

        col4.metric(
            "Suspicious Alerts",
            len(alerts)
        )

        st.markdown("---")

        # -----------------------------------
        # ARP TRAFFIC ANALYSIS
        # -----------------------------------

        st.header("📊 ARP Traffic Analysis")

        chart_data = pd.DataFrame({
            "Packet Type": ["Requests", "Replies"],
            "Count": [requests, replies]
        })

        st.bar_chart(
            chart_data,
            x="Packet Type",
            y="Count"
        )

        st.markdown("---")

        # -----------------------------------
        # CAPTURED PACKET DETAILS
        # -----------------------------------

        st.header("📋 Captured ARP Packet Details")

        st.dataframe(
            df.tail(100).iloc[::-1],
            width="stretch",
            hide_index=True
        )
        st.subheader("🚨 Suspicious Packets")

        if not alerts.empty:
            st.dataframe(
                alerts.tail(20).iloc[::-1],
                width="stretch"
            )
        else:
            st.success("No suspicious packets detected.")

        st.markdown("---")

        # -----------------------------------
        # SECURITY ALERTS
        # -----------------------------------

        st.header("⚠️ Security Alerts")

        if not alerts.empty:

            for _, row in alerts.tail(20).iloc[::-1].iterrows():

                st.warning(
                    f"{row['Time']} - {row['Alert']} "
                    f"(Source IP: {row['Source IP']})"
                )

        else:

            st.success(
                "No suspicious patterns detected in captured data."
            )

        st.markdown("---")

        # -----------------------------------
        # SYSTEM STATUS
        # -----------------------------------

        st.success(
            "🟢 ARP Monitoring Dashboard is running successfully!"
        )

        st.caption(
            "Dashboard automatically refreshes every 3 seconds."
        )

    except Exception as e:

        st.error(f"Error reading ARP data: {e}")

else:

    st.info(
        "No ARP data found. Start capture_arp.py first."
    )

    st.write("Waiting for captured packets...")
