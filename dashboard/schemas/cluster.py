"""Item 12's Cluster API request shapes - a thin HTTP face on Ders 46's
core/distributed/coordinator.Coordinator, held as a single long-lived instance in
dashboard/services/cluster_service.py for the life of the API process."""

from __future__ import annotations

from pydantic import BaseModel


class RestartWorkerRequest(BaseModel):
    node_id: str
