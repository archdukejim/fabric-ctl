# Keycloak, pre-built ("optimized"). Build-time options are baked in here so
# the container starts with `start --optimized`: no Quarkus re-augmentation
# at every boot, which (a) lets the root filesystem be read-only and (b)
# makes startup much faster on a Raspberry Pi.
#
# Changing any build-time option below requires rebuilding this image.
# Both bases are always given by the compose file or docker-bake.hcl: digest-pinned
# refs from fabric/images.lock.yaml (no default, so an unpinned build cannot happen).
#
# The first stage compiles fabric's sign-in step (provider/, manual 1.3.7.16.3) with
# javac alone, against the jars of the Keycloak it will run in. The jar is the same
# for every architecture, so the stage runs on the build machine's own.
ARG BASE_IMAGE
ARG JDK_IMAGE
FROM ${BASE_IMAGE} AS keycloak
FROM --platform=$BUILDPLATFORM ${JDK_IMAGE} AS step
COPY --from=keycloak /opt/keycloak/lib/lib /kc
COPY provider/*.java /src/
COPY provider/AuthenticatorFactory.service /out/META-INF/services/org.keycloak.authentication.AuthenticatorFactory
RUN javac -Xlint:all -Werror -proc:none -cp "/kc/main/*:/kc/boot/*" -d /out /src/*.java \
    && jar --create --file /fabric-signin.jar -C /out .

FROM ${BASE_IMAGE} AS builder
COPY --from=step /fabric-signin.jar /opt/keycloak/providers/fabric-signin.jar

ENV KC_DB=postgres \
    KC_HEALTH_ENABLED=true \
    KC_METRICS_ENABLED=false
RUN /opt/keycloak/bin/kc.sh build

FROM ${BASE_IMAGE}
ARG BASE_IMAGE
ARG JDK_IMAGE
LABEL org.fabric.base="${BASE_IMAGE}" org.fabric.jdk="${JDK_IMAGE}"
COPY --from=builder /opt/keycloak/ /opt/keycloak/
ENV KC_DB=postgres \
    KC_HEALTH_ENABLED=true
ENTRYPOINT ["/opt/keycloak/bin/kc.sh"]
CMD ["start", "--optimized"]
