# Lẩu IPA — Dockerfile
# LƯU Ý TRUNG THỰC: Dockerfile này CHƯA được build kiểm chứng trong môi trường
# tạo ra nó (máy đó không có Docker và không kiểm chứng được repo zsign).
# Stage "zsign-build" là điểm có thể thất bại rõ ràng nhất: nếu lệnh build
# của zsign upstream thay đổi, build sẽ dừng ngay tại stage đó với log rõ ràng
# thay vì tạo ra image hỏng âm thầm. Hãy chạy `docker compose build` và xem log.

# ---------- Stage 1: build zsign từ mã nguồn upstream ----------
FROM alpine:3.20 AS zsign-build
ARG ZSIGN_REPO=https://github.com/zhlynn/zsign.git
# Ghim ref cụ thể (tag/commit) sau khi bạn kiểm chứng repo; mặc định master.
ARG ZSIGN_REF=master
RUN apk add --no-cache git build-base openssl-dev openssl-libs-static zlib-dev zlib-static
WORKDIR /build
RUN git clone --depth 1 --branch "${ZSIGN_REF}" "${ZSIGN_REPO}" zsign-src
WORKDIR /build/zsign-src
# Build theo Makefile upstream; nếu upstream đổi cách build, bước này fail rõ ràng.
RUN make -j"$(nproc)" || make
# Tìm binary zsign vừa build (vị trí có thể là ./bin/zsign hoặc ./zsign tùy phiên bản).
RUN set -eu; \
    found="$(find . -type f -name zsign -perm -u+x | head -n 1)"; \
    if [ -z "$found" ]; then echo "LỖI: build xong nhưng không tìm thấy binary zsign" >&2; ls -laR . >&2; exit 1; fi; \
    cp "$found" /usr/local/bin/zsign; \
    /usr/local/bin/zsign -h || true

# ---------- Stage 2: server Node.js (zero dependency) ----------
FROM node:22-alpine
RUN apk add --no-cache openssl libstdc++ ca-certificates tini
WORKDIR /app
COPY package.json server.js ./
COPY lib ./lib
COPY public ./public
COPY --from=zsign-build /usr/local/bin/zsign /usr/local/bin/zsign
ENV NODE_ENV=production \
    PORT=3000 \
    HOST=0.0.0.0 \
    DATA_DIR=/data \
    ZSIGN_PATH=/usr/local/bin/zsign
# ZSIGN_ARGS_TEMPLATE cố ý KHÔNG đặt mặc định: hãy chạy `zsign -h` trong
# container để kiểm chứng flag của bản build của bạn rồi đặt template
# trong docker-compose.yml / .env (xem .env.example và README).
RUN mkdir -p /data && chown -R node:node /data /app
USER node
VOLUME ["/data"]
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:3000/healthz || exit 1
ENTRYPOINT ["/sbin/tini", "--"]
CMD ["node", "server.js"]
