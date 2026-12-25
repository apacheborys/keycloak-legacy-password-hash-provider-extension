package io.github.apacheborys.keycloak.legacyhash;

/** A limit an operator can set with `--spi-password-hashing--<canonical id>--<name>`. */
record LimitOption(String name, long defaultValue, long ceiling) {
}
