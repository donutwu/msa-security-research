# �������q�� Python 映像檔
FROM python:3.11-slim

# 設定工作目錄
WORKDIR /app
ENV PYTHONUNBUFFERED=1
# ���s�����M�����w��
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# ���s���R���{���X (app.py)
COPY src/ ./src/
COPY main.py .

# 5. �]�w Python Path�A�T�O������ import �B�@���`
ENV PYTHONPATH=/app

# 6. 開啟Prometheus ������ 8000 ���f
EXPOSE 8000

# 7. 啟動主程式
CMD ["python3", "main.py"]