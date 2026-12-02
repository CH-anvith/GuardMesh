FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY guardmesh guardmesh
COPY api api
COPY policies policies
COPY frontend frontend
RUN useradd --create-home guardmesh && mkdir /state && chown guardmesh /state
USER guardmesh
ENV GUARDMESH_DB=/state/guardmesh.db
CMD ["uvicorn","api.main:app","--host","0.0.0.0","--port","8001"]
