FROM python:3.12-slim

WORKDIR /app

COPY . .

# 暴露端口（虽然平台会覆盖，但写上比较规范）
EXPOSE 18080

CMD ["python", "test.py", "--host", "0.0.0.0"]