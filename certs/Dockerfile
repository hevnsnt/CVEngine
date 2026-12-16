FROM alpine:3.25@sha256:5cae533270ab7301a6d13ec3c452b0c9e5b5072dd042cd66a03b3d870b7ee0f1

RUN apk update && \
    apk add --no-cache openssl && \
    rm -rf /var/cache/apk/*

RUN echo "[ v3_ca ]" >>/etc/ssl/openssl.cnf && \
    echo "basicConstraints = critical, CA:TRUE" >>/etc/ssl/openssl.cnf && \
    echo "subjectKeyIdentifier = hash" >>/etc/ssl/openssl.cnf && \
    echo "authorityKeyIdentifier = keyid:always,issuer:always" >>/etc/ssl/openssl.cnf && \
    echo "keyUsage = critical, digitalSignature, cRLSign, keyCertSign" >>/etc/ssl/openssl.cnf

COPY entrypoint.sh /
RUN chmod +x /entrypoint.sh

ENTRYPOINT ["/entrypoint.sh"]
