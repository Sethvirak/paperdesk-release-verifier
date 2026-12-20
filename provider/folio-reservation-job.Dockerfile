FROM docker.io/library/python@sha256:f481e1001ca552255d1ce3c39ecda716b6fd2e4787e2f31ff01253a445dbbf3f

WORKDIR /opt/folio-reservation
ENV PYTHONPATH=/opt/folio-reservation/scripts:/opt/folio-reservation PYTHONDONTWRITEBYTECODE=1

COPY .github/folio-maintenance-owner-trust.json .github/
COPY provider/__init__.py provider/folio_reservation_job.py provider/folio_reservation_proof.py provider/folio_production_reservation.py provider/private_release_bridge_azure.py provider/
COPY scripts/folio_maintenance_handoff.py scripts/folio_maintenance_owner_approval.py scripts/folio_maintenance_publish.py scripts/folio_reservation_recovery.py scripts/folio_maintenance_publisher.py scripts/folio_single_onedeploy.py scripts/private_release_mailbox.py scripts/private_release_v2_accepted_proof.py scripts/verify_folio_pilot_azure.py scripts/

RUN groupadd --gid 10001 folio-proof \
    && useradd --uid 10001 --gid folio-proof --no-create-home --shell /usr/sbin/nologin folio-proof

USER 10001:10001
RUN getent passwd "$(id -u)" && command -v ssh-keygen && python -m provider.folio_reservation_job --help
ENTRYPOINT ["python", "-m", "provider.folio_reservation_job"]
