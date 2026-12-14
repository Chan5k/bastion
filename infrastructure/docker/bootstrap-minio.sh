#!/bin/sh
set -eu

if [ "$S3_ACCESS_KEY_ID" = "$MINIO_ROOT_USER" ]; then
  echo 'Use a separate app storage identity.' >&2
  exit 1
fi

mc alias set local http://minio:9000 "$MINIO_ROOT_USER" "$MINIO_ROOT_PASSWORD" >/dev/null
for bucket in "$S3_BUCKET_UPLOADS" "$S3_BUCKET_ARTIFACTS" "$SENTINEL_BUCKET_INPUTS" "$SENTINEL_BUCKET_REPORTS"; do
  case "$bucket" in
    ''|*[!a-z0-9.-]*) echo 'Invalid storage bucket name.' >&2; exit 1 ;;
  esac
  mc mb --ignore-existing "local/$bucket" >/dev/null
  mc anonymous set none "local/$bucket" >/dev/null
done

cat >/tmp/bastion-storage-policy.json <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
      "Resource": ["arn:aws:s3:::$S3_BUCKET_UPLOADS", "arn:aws:s3:::$S3_BUCKET_ARTIFACTS", "arn:aws:s3:::$SENTINEL_BUCKET_INPUTS", "arn:aws:s3:::$SENTINEL_BUCKET_REPORTS"]
    },
    {
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
      "Resource": ["arn:aws:s3:::$S3_BUCKET_UPLOADS/*", "arn:aws:s3:::$S3_BUCKET_ARTIFACTS/*", "arn:aws:s3:::$SENTINEL_BUCKET_INPUTS/*", "arn:aws:s3:::$SENTINEL_BUCKET_REPORTS/*"]
    }
  ]
}
EOF
mc admin policy create local bastion-storage /tmp/bastion-storage-policy.json >/dev/null
mc admin user add local "$S3_ACCESS_KEY_ID" "$S3_SECRET_ACCESS_KEY" >/dev/null
mc admin policy attach local bastion-storage --user "$S3_ACCESS_KEY_ID" >/dev/null
lifecycle=$(mc ilm rule export "local/$S3_BUCKET_UPLOADS" 2>/dev/null || true)
case "$lifecycle" in
  *'"Expiration":{"Days":7}'*) ;;
  *) mc ilm rule add --expire-days 7 "local/$S3_BUCKET_UPLOADS" >/dev/null ;;
esac
echo 'Private storage ready.'
