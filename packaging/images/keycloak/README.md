# jinja/keycloak/build

Build context of the local image `fabric/keycloak:local`, copied (not
rendered) to `/opt/keycloak/build/` by `deploy.py`; rebuilt when it changes or
its base differs (`fabriclib/images/needs_rebuild.py`).

| File | What |
|---|---|
| `Dockerfile` | Compiles fabric's sign-in step in a first stage on `JDK_IMAGE` (pinned `image_jdk`), then runs `kc.sh build` with it and fabric's build-time options on `BASE_IMAGE` (pinned `image_keycloak`), so the container starts `--optimized` with a read-only root; labels `org.fabric.base`, `org.fabric.jdk` |
| `provider/` | The sign-in step's sources: Keycloak's password step, which also makes a carried person's Kerberos keys at their first sign-in (1.3.7.16.3) |
| `.dockerignore` | Keeps `__pycache__` and `*.pyc` out of the build context |
