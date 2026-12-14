# syntax=docker/dockerfile:1
# Builds ggssl.so for one PHP version, on the system the consumers run: Ubuntu 24.04 with PHP from
# the PPA ondrej/php. OpenSSL 1.0.1 is compiled here and linked into ggssl.so statically (see README),
# so the file needs nothing but glibc and the PHP it was built for.
#
#   docker build --build-arg PHP_VERSION=8.5 --target artifact --output type=local,dest=out .
#   -> out/ggssl.so
#
# .github/workflows/release.yml runs exactly this and attaches the file to a GitHub release.
ARG PHP_VERSION=8.5

# Only writes the apt source of the PPA (its signing key is inside that file)
FROM ubuntu:24.04 AS ppa
RUN apt-get update -y \
 && apt-get install -y --no-install-recommends ca-certificates gnupg software-properties-common \
 && add-apt-repository -y -n ppa:ondrej/php \
 && cp /etc/apt/sources.list.d/ondrej-ubuntu-php-*.sources /ondrej-php.sources


FROM ubuntu:24.04 AS build

# an ARG declared before the first FROM is not visible inside a stage without this line
ARG PHP_VERSION
ARG OPENSSL_LEGACY_VERSION=1.0.1e
ARG OPENSSL_LEGACY_SHA256=f74f15e8c8ff11aa3d5bb5f276d202ec18d7246e95f961db76054199c69c1ae3

# ca-certificates first: the PPA is read over https
RUN apt-get update -y && apt-get install -y --no-install-recommends ca-certificates
COPY --from=ppa /ondrej-php.sources /etc/apt/sources.list.d/ondrej-php.sources

RUN apt-get update -y && apt-get install -y --no-install-recommends \
	build-essential \
	perl \
	php$PHP_VERSION-cli \
	php$PHP_VERSION-dev \
	wget

WORKDIR /build

# no -j: the old OpenSSL makefiles do not survive a parallel build
RUN wget -q https://www.openssl.org/source/old/1.0.1/openssl-$OPENSSL_LEGACY_VERSION.tar.gz \
	&& echo "$OPENSSL_LEGACY_SHA256  openssl-$OPENSSL_LEGACY_VERSION.tar.gz" | sha256sum -c - \
	&& tar xzf openssl-$OPENSSL_LEGACY_VERSION.tar.gz \
	&& cd openssl-$OPENSSL_LEGACY_VERSION \
	&& ./config no-shared no-asm -fPIC \
	&& make depend \
	&& make build_crypto

COPY src /build/src

# phpize and php-config by their versioned names: the unversioned ones may point to another PHP
RUN cd src \
	&& phpize$PHP_VERSION \
	&& ./configure --enable-ggssl \
		--with-php-config=/usr/bin/php-config$PHP_VERSION \
		--with-openssl-legacy=/build/openssl-$OPENSSL_LEGACY_VERSION/libcrypto.a \
	&& make \
	&& mkdir /out \
	&& cp modules/ggssl.so /out/ggssl.so

# The build fails here if the legacy OpenSSL is not inside ggssl.so, if some OpenSSL symbol is
# still expected from outside, or if the extension does not decode the sample CSR of test.php
RUN ! ldd /out/ggssl.so | grep -q libcrypto \
	&& ! nm -D /out/ggssl.so | grep ' U ' | grep -E 'X509|PEM|BIO|ASN1' \
	&& grep -aq "OpenSSL $OPENSSL_LEGACY_VERSION" /out/ggssl.so \
	&& php$PHP_VERSION -d extension=/out/ggssl.so src/test.php > /tmp/test.out \
	&& grep -q '"version"' /tmp/test.out \
	&& ! grep -q '^bool(false)' /tmp/test.out


# Nothing but the file: "docker build --target artifact --output ..." writes it to the host
FROM scratch AS artifact
COPY --from=build /out/ggssl.so /ggssl.so
