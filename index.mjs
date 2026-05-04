import { S3Client } from "@aws-sdk/client-s3";
import { createPresignedPost } from "@aws-sdk/s3-presigned-post";

// Validate env vars at cold start
const BUCKET_NAME = process.env.BUCKET_NAME;
const AWS_REGION = process.env.AWS_REGION;
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || "*";
const MAX_FILE_SIZE = 10 * 1024 * 1024; // 10MB
const MIN_FILE_SIZE = 1;
const URL_EXPIRY = 60; // 1 minute

if (!BUCKET_NAME || !AWS_REGION) {
  throw new Error("Missing required environment variables: BUCKET_NAME, AWS_REGION");
}

const s3 = new S3Client({ region: AWS_REGION });

// Allowed MIME types with their valid extensions
const ALLOWED_TYPES = {
  "image/png": ["png"],
  "image/jpeg": ["jpg", "jpeg"],
  "application/pdf": ["pdf"],
};

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": ALLOWED_ORIGIN,
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
  "Content-Type": "application/json",
};

// Sanitize fileName to prevent path traversal or injection
const sanitizeFileName = (fileName) => {
  return fileName
    .replace(/[^a-zA-Z0-9._-]/g, "_")
    .substring(0, 200);
};

const buildResponse = (statusCode, body) => ({
  statusCode,
  headers: CORS_HEADERS,
  body: JSON.stringify(body),
});

export const handler = async (event) => {
  const requestId =
    event.requestContext?.requestId ?? crypto.randomUUID();

  // Handle CORS preflight
  if (event.httpMethod === "OPTIONS") {
    return buildResponse(200, {});
  }

  try {
    const body = JSON.parse(event.body || "{}");
    const { fileName, fileType } = body;

    // Presence validation
    if (!fileName || !fileType) {
      return buildResponse(400, {
        error: "Missing fileName or fileType",
        requestId,
      });
    }

    // MIME type validation
    if (!ALLOWED_TYPES[fileType]) {
      return buildResponse(400, {
        error: `Invalid file type. Allowed: ${Object.keys(ALLOWED_TYPES).join(", ")}`,
        requestId,
      });
    }

    // Extension vs MIME mismatch validation
    const ext = fileName.split(".").pop()?.toLowerCase();
    if (!ALLOWED_TYPES[fileType].includes(ext)) {
      return buildResponse(400, {
        error: `File extension ".${ext}" does not match the provided file type "${fileType}"`,
        requestId,
      });
    }

    const sanitizedFileName = sanitizeFileName(fileName);
    const key = `contact-form/${crypto.randomUUID()}-${sanitizedFileName}`;

    // Use createPresignedPost to enforce file size and content-type on S3 side
    const { url, fields } = await createPresignedPost(s3, {
      Bucket: BUCKET_NAME,
      Key: key,
      Conditions: [
        ["content-length-range", MIN_FILE_SIZE, MAX_FILE_SIZE],
        ["eq", "$Content-Type", fileType],
      ],
      Fields: {
        "Content-Type": fileType,
      },
      Expires: URL_EXPIRY,
    });

    // Structured log for successful presigned URL generation
    console.log(
      JSON.stringify({
        message: "Presigned POST URL generated",
        requestId,
        key,
        fileType,
        sanitizedFileName,
      })
    );

    return buildResponse(200, {
      uploadUrl: url,
      fields, // client must include these fields in the multipart form POST
      key,
      requestId,
    });
  } catch (err) {
    // Structured error log for CloudWatch filtering
    console.error(
      JSON.stringify({
        message: "Failed to generate presigned URL",
        requestId,
        error: err.message,
        stack: err.stack,
      })
    );

    return buildResponse(500, {
      error: "Internal server error",
      requestId,
    });
  }
};