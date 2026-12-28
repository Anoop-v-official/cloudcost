FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /cloudcost-server ./cmd/server \
 && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /cloudcost ./cmd/cli

FROM alpine:3.20
RUN apk add --no-cache ca-certificates && adduser -D -u 10001 cloudcost
USER cloudcost
WORKDIR /app
COPY --from=build /cloudcost-server /cloudcost ./
ENV PORT=8080 DATA_DIR=/data
VOLUME ["/data"]
EXPOSE 8080
ENTRYPOINT ["./cloudcost-server"]
