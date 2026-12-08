# escape=`
# Pinned in forms a line-by-line parser gets wrong: a backtick escape
# directive, continuations, lowercase keywords, tabs, an alias used in
# another case, ARG expansion with a literal digest, and a heredoc whose
# body has "from ... import" and "FROM" lines that are not instructions.
ARG REG=docker.io
ARG	TAG=3.12
FROM --platform=linux/amd64 `
  ${REG}/library/python:${TAG}@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa AS Build
RUN <<PY
from os import path
FROM python:latest
PY
from build as test
FROM ${UNSET}/python:3.12@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
FROM ${OTHER:-python:3.12@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa} AS final
