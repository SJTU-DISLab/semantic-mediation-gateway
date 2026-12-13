# The normal build uses the official Python image.  ``PYTHON_BASE`` is an
# explicit escape hatch for sites that mirror the same Linux/amd64 runtime;
# the stage name makes the selected provenance visible in ``docker history``.
ARG PYTHON_BASE=python:3.11.9-slim-bookworm
FROM ${PYTHON_BASE}

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY pyproject.toml requirements.txt /app/
COPY src /app/src
COPY experiments /app/experiments
COPY scripts /app/scripts
COPY artifacts/hardhat/contracts/VerifiableReservationGateway.sol/VerifiableReservationGateway.json /app/artifacts/hardhat/contracts/VerifiableReservationGateway.sol/VerifiableReservationGateway.json
RUN python -m pip install --no-cache-dir .

ENTRYPOINT ["python", "/app/scripts/run_cloud_role.py"]
