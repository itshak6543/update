from xml.parsers.expat import errors

from google.cloud import storage
from google.cloud import artifactregistry_v1
import os
import json
import google.cloud.logging
import logging
from fastapi import FastAPI, Response, Request
import hypercorn.config
import hypercorn.asyncio
import asyncio
import base64
import re

app = FastAPI()

client = google.cloud.logging.Client()
client.setup_logging()

project_id = os.getenv("PROJECT_ID")
bucket_name = os.getenv('BUCKET')
image_path = "/Ocean/releases/v0.0.0-test"

@app.post("/updates")
async def get_file_data(request: Request):
    if not bucket_name:
        logging.error("Missing required environment variable: BUCKET")
        return {'error': "Request requires 'BUCKET' environment variable to be set."}

    try:
        body = await request.json()
        object_name = body.get("file_version")

        if not object_name:
            return {"error": "Missing file_version"}
        full_path = f"{image_path}/{object_name}"

        storage_client = storage.Client(project=project_id)
        bucket = storage_client.bucket(bucket_name)
        blob = bucket.blob(full_path)

        if not blob.exists():
            logging.warning("File '%s' not found in bucket '%s'.", object_name, bucket_name)
            return {"message": "File not found"}
        logging.info("Downloading object '%s' from bucket '%s'.", object_name, bucket_name)
        content = blob.download_as_bytes()

        return Response(
            content=content, 
            media_type="application/octet-stream",
            headers={"Content-Disposition": f"attachment; filename=\"{object_name}\""}
        )

    except Exception as e:
        logging.exception("An unexpected error occurred: %s", e)
        return {'error': str(e)}


@app.get("/health")
async def health_check():
    return {"status": "ok"}