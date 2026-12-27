FROM python:3.12-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends git openssl ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 lit-task-broker \
    && useradd --system --uid 10001 --gid lit-task-broker --home-dir /var/lib/lit-task-broker --shell /usr/sbin/nologin lit-task-broker \
    && mkdir -p /var/lib/lit-task-broker /var/lib/lit-task-broker-replica /var/lib/lit-task-broker-backup /etc/lit-task-broker \
    && chown 10001:10001 /var/lib/lit-task-broker /var/lib/lit-task-broker-replica /var/lib/lit-task-broker-backup \
    && chmod 0700 /var/lib/lit-task-broker /var/lib/lit-task-broker-replica /var/lib/lit-task-broker-backup /etc/lit-task-broker

WORKDIR /opt/openlit-broker
COPY LICENSE NOTICE.md pyproject.toml ./
COPY \
    tools/broker_admission.py \
    tools/broker_cli.py \
    tools/broker_db.py \
    tools/broker_observability.py \
    tools/forge_adapter.py \
    tools/github_app_credentials.py \
    tools/github_queue_coordinator.py \
    tools/task_broker.py \
    tools/task_broker_checkpoint.py \
    tools/task_broker_client.py \
    tools/task_broker_failover.py \
    tools/task_broker_freeze_proposal.py \
    tools/task_broker_policy_observer.py \
    tools/task_broker_quorum.py \
    tools/task_broker_quorum_backup.py \
    tools/task_broker_quorum_backup_job.py \
    tools/task_broker_renew_client.py \
    tools/task_broker_replica.py \
    tools/task_broker_workspace.py \
    tools/task_ownership.py \
    ./tools/

RUN pip install --no-cache-dir --no-build-isolation .

ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1

USER lit-task-broker
WORKDIR /var/lib/lit-task-broker

ENTRYPOINT ["lit-broker"]
CMD ["serve", "--config", "/etc/lit-task-broker/config.json", "--ready-file", "/var/lib/lit-task-broker/ready.json"]
