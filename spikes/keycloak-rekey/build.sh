#!/bin/bash
# Spike Q22 (manual 2.3.6.34): build the sign-in step as a Keycloak provider with nothing but a JDK and Keycloak's own
# jars, put it in an image made from fabric's Keycloak image, and run Keycloak from that. Run as root in the sandbox's
# box, from this folder. Throwaway.
set -euo pipefail
W=/root/rekey
JDK=${JDK:-eclipse-temurin:21-jdk}
IMAGE=$(docker inspect -f '{{.Config.Image}}' keycloak)
rm -rf /root/rekey
mkdir -p "$W"
mkdir -p "$W/src" "$W/out/META-INF/services"
cp *.java "$W/src/"
cp AuthenticatorFactory.service "$W/out/META-INF/services/org.keycloak.authentication.AuthenticatorFactory"
cid=$(docker create "$IMAGE")
docker cp "$cid:/opt/keycloak/lib/lib" "$W/lib" >/dev/null
docker rm "$cid" >/dev/null
echo "jars to compile against: $(ls "$W/lib/main" "$W/lib/boot" | wc -l)"
time docker run --rm -v "$W:/w" "$JDK" sh -c \
    'javac -cp "/w/lib/main/*:/w/lib/boot/*" -d /w/out /w/src/*.java && jar cf /w/fabric-rekey.jar -C /w/out . && ls -l /w/fabric-rekey.jar'
cat > "$W/Dockerfile" <<DOCKER
FROM $IMAGE
COPY fabric-rekey.jar /opt/keycloak/providers/
RUN /opt/keycloak/bin/kc.sh build
DOCKER
time docker build -q -t fabric/keycloak:rekey "$W"
docker images --format '{{.Repository}}:{{.Tag}} {{.Size}}' | grep -i keycloak
