# nginx 1.18.0: outdated on purpose (CVE-2021-23017 among others).
# Local lab only (see ../../README.md). Never expose this image on a network.
#
# The base image is pinned by the digest of its multi-architecture index.
FROM nginx:1.18.0-alpine@sha256:93baf2ec1bfefd04d29eb070900dd5d79b0f79863653453397e55a5b663a6cb1

# The build context is demo/targets/ (see compose.yaml): the page and jQuery are shared with Apache.
COPY nginx/nginx.conf /etc/nginx/nginx.conf
COPY nginx/html/ /usr/share/nginx/html/
COPY shared/site/ /usr/share/nginx/html/site/

# - nginx.conf is normalized to LF (a Windows checkout may have converted it);
# - the default pages are removed, so that the site root shows a directory listing;
# - /.git/HEAD is a synthetic file, created here because a ".git" folder cannot be versioned.
RUN set -eu; \
    sed -i 's/\r$//' /etc/nginx/nginx.conf; \
    rm -f /usr/share/nginx/html/index.html /usr/share/nginx/html/50x.html; \
    mkdir -p /usr/share/nginx/html/.git; \
    printf 'ref: refs/heads/main\n' > /usr/share/nginx/html/.git/HEAD; \
    find /usr/share/nginx/html -type d -exec chmod 755 {} +; \
    find /usr/share/nginx/html -type f -exec chmod 644 {} +
