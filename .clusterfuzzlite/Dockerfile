# Image used by ClusterFuzzLite to build the fuzz targets in this repository.
FROM gcr.io/oss-fuzz-base/base-builder-python
COPY . $SRC/sara
COPY .clusterfuzzlite/build.sh $SRC/build.sh
WORKDIR $SRC/sara
