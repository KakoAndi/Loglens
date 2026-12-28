"""Dashboard Streamlit: HANYA lapisan tampilan.

Parsing dan deteksi dilakukan oleh `loglens.pipeline.analyze()`, sama persis
dengan CLI. Jangan menaruh logika deteksi di folder ini.

Aturan keamanan tampilan: teks yang berasal dari log tidak boleh dikirim ke
fungsi yang menafsirkan Markdown/HTML (`st.markdown`, `st.write`, label
expander, dsb.). Gunakan `st.text`, `st.code`, atau `st.dataframe`.
"""
