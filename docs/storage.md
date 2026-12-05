# Storage

celomem keeps the encrypted chunks in a bucket you own. The server reads and
writes them; browsers never talk to the bucket. So keep it **private**, and no
CORS setup is needed.

`celomem setup` asks for the details below and checks them by writing, reading
and deleting a test object. After deploying, `celomem status` repeats that check
from the server.

The key needs permission to **write, read, delete and list** objects in the
bucket. Objects are stored as:

```
celomem/<share id>/<file id>/<chunk>       shared files
celomem-ask/<ask id>/<file id>/<chunk>     uploads waiting for `celomem ask` (deleted when it ends)
celomem-health/<random>                    test objects (deleted right away)
```

You can share one bucket with other things; celomem only touches these prefixes.

## Cloudflare R2

Free up to 10 GB, with no egress fees.

1. **R2 → Create bucket** (any name and location).
2. **R2 → Manage API tokens → Create API token**: permission *Object Read &
   Write*, applied to that bucket. Copy the **Access Key ID** and **Secret
   Access Key** (shown once).
3. The bucket's **Settings** page shows the S3 API URL,
   `https://<account id>.r2.cloudflarestorage.com/<bucket>`. `celomem setup`
   takes it as is.

```
CELOMEM_S3_ENDPOINT=https://<account id>.r2.cloudflarestorage.com
CELOMEM_S3_REGION=auto
```

For EU-jurisdiction buckets the host is `<account id>.eu.r2.cloudflarestorage.com`.

## Backblaze B2

10 GB free.

1. **Buckets → Create a Bucket**, *Private*.
2. **Application Keys → Add a New Application Key**, with access to that bucket
   only and *Read and Write*. Copy the **keyID** and **applicationKey**.
3. The bucket shows its **Endpoint**, e.g. `s3.us-west-004.backblazeb2.com`; the
   region is the part after `s3.`.

```
CELOMEM_S3_ENDPOINT=https://s3.us-west-004.backblazeb2.com
CELOMEM_S3_REGION=us-west-004
```

## Amazon S3

1. Create a bucket with *Block all public access* on.
2. In IAM, create a user with this policy, then an access key for it:
   ```json
   {
     "Version": "2012-10-17",
     "Statement": [
       { "Effect": "Allow", "Action": ["s3:PutObject", "s3:GetObject", "s3:DeleteObject"],
         "Resource": "arn:aws:s3:::YOUR-BUCKET/*" },
       { "Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::YOUR-BUCKET" }
     ]
   }
   ```

```
CELOMEM_S3_ENDPOINT=https://s3.<region>.amazonaws.com
CELOMEM_S3_REGION=<region>
```

## Filebase

Use an S3-compatible object storage bucket, **not** an IPFS bucket.

```
CELOMEM_S3_ENDPOINT=https://s3.filebase.io
CELOMEM_S3_REGION=us-east-1
```

## MinIO, Hetzner, Wasabi, Scaleway, Garage, SeaweedFS…

Anything that speaks S3 with path-style URLs (`<endpoint>/<bucket>/<key>`) and
Signature V4 works. Use the endpoint and region your provider documents
(`us-east-1` is a safe default when it says nothing).

## Vercel Blob

Only when the server runs on Vercel. In the project: **Storage → Create →
Blob**, choose **Private** access (it can't be changed later), and connect it to
the project. Vercel adds `BLOB_READ_WRITE_TOKEN` itself. Set
`CELOMEM_STORAGE=vercel` if you also have `CELOMEM_S3_*` variables set.

## Moving from Vercel Blob to a bucket

Every link and file stays the same: objects are copied under the same names.

1. Add the `CELOMEM_S3_*` variables to the server and redeploy, but keep
   `CELOMEM_STORAGE=vercel` for now.
2. Stop uploading, then run `celomem migrate-storage`. The server copies the
   objects, compares both stores and reads a few objects back. Run it again
   until it says everything is in the bucket.
3. Set `CELOMEM_STORAGE=s3` and redeploy. `celomem status` now says *S3 bucket*.
4. Open an old link to check, then delete the Blob store.
