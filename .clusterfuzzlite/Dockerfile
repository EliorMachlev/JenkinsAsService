# The base image ClusterFuzzLite provides for Python targets (Atheris, PyInstaller and the build helpers
# are in it), pinned by digest; Dependabot (docker ecosystem) proposes updates.
FROM gcr.io/oss-fuzz-base/base-builder-python:v1@sha256:01a73cbae6f5d707f3c9133234ae8000d627f8d9463083cd9dbd5685b61e1376

COPY . $SRC/JenkinsAsService
WORKDIR $SRC/JenkinsAsService
COPY .clusterfuzzlite/build.sh $SRC/
