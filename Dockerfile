FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8000 \
    AMIN_STATE_FILE=/tmp/amin_security_state.json

WORKDIR /app

COPY AMIN_Final/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY AMIN_Final/ /app/AMIN_Final/

# Copy initial state file to writable /tmp location for Render container
RUN if [ -f /app/AMIN_Final/amin_security_state.json ]; then \
      cp /app/AMIN_Final/amin_security_state.json /tmp/amin_security_state.json && \
      chmod 666 /tmp/amin_security_state.json; \
    fi

WORKDIR /app/AMIN_Final
CMD ["sh", "-c", "uvicorn app:app --host 0.0.0.0 --port ${PORT:-8000}"]
