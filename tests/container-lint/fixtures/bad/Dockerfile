# Deliberately bad: unpinned latest tag, tag without digest, unpinned pip,
# an ARG-based base whose default has no digest, and a relative WORKDIR
# (DL3000, hadolint level error, so the default high gate trips).
ARG BASE=python:3.12
FROM python:latest
RUN pip install flask
FROM ${BASE} AS build
FROM alpine:3.19
COPY . /app
WORKDIR app
