# The base image ClusterFuzzLite provides for Python targets (Atheris, PyInstaller and the build helpers
# are in it), pinned by digest; Dependabot (docker ecosystem) proposes updates.
FROM gcr.io/oss-fuzz-base/base-builder-python:v1@sha256:4eb7e47dca99e8881aeb3c35d54b50bdf8c44f38403ac21e4c11a3fa9b6201ef

COPY . $SRC/JenkinsAsService
WORKDIR $SRC/JenkinsAsService
COPY .clusterfuzzlite/build.sh $SRC/
