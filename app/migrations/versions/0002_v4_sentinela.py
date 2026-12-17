"""Versão 4.0.0: contatos exclusivos por domínio, pausa de alertas e estágio do domínio

Revision ID: 0002
Revises: 0001
"""
import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # --- Domínios: pausa de alertas e estágio do ciclo de vida
    op.add_column("domains", sa.Column("alerts_paused", sa.Boolean(), nullable=False, server_default="0"))
    op.add_column("domains", sa.Column("paused_at", sa.DateTime(), nullable=True))
    op.add_column("domains", sa.Column("lifecycle", sa.String(length=32), nullable=True))
    op.add_column("domains", sa.Column("lifecycle_since", sa.DateTime(), nullable=True))

    # --- Contatos: domain_id preenchido = contato exclusivo daquele domínio
    op.add_column("contacts", sa.Column("domain_id", sa.Integer(), nullable=True))
    op.create_index(op.f("ix_contacts_domain_id"), "contacts", ["domain_id"], unique=False)
    op.create_foreign_key("contacts_domain_fk", "contacts", "domains", ["domain_id"], ["id"], ondelete="CASCADE")
    op.drop_constraint("uq_contact_user_kind_value", "contacts", type_="unique")
    op.create_unique_constraint("uq_contact_scope", "contacts", ["user_id", "domain_id", "kind", "value"])

    # Contatos sem nome usados por um único domínio vieram do formulário do domínio:
    # passam a ser exclusivos dele. Os com nome ou usados em vários domínios continuam em Contatos.
    conn = op.get_bind()
    rows = conn.execute(sa.text(
        "SELECT c.id, MIN(dc.domain_id) FROM contacts c "
        "JOIN domain_contacts dc ON dc.contact_id = c.id "
        "WHERE c.name = '' OR c.name IS NULL "
        "GROUP BY c.id HAVING COUNT(*) = 1"
    )).all()
    for contact_id, domain_id in rows:
        conn.execute(sa.text("UPDATE contacts SET domain_id = :d WHERE id = :c"), {"d": domain_id, "c": contact_id})
        conn.execute(sa.text("DELETE FROM domain_contacts WHERE contact_id = :c"), {"c": contact_id})
    if rows:
        print(f"[*] Migração 0002: {len(rows)} contato(s) passaram a ser exclusivos do seu domínio.", flush=True)


def downgrade() -> None:
    conn = op.get_bind()
    rows = conn.execute(sa.text("SELECT id, domain_id FROM contacts WHERE domain_id IS NOT NULL")).all()
    for contact_id, domain_id in rows:
        conn.execute(sa.text("INSERT IGNORE INTO domain_contacts (domain_id, contact_id) VALUES (:d, :c)"),
                     {"d": domain_id, "c": contact_id})
    # Exclusivos repetidos (mesmo destino em dois domínios) não cabem na regra antiga
    conn.execute(sa.text(
        "DELETE c1 FROM contacts c1 JOIN contacts c2 ON c1.user_id = c2.user_id AND c1.kind = c2.kind "
        "AND c1.value = c2.value AND c1.id > c2.id"
    ))
    op.drop_constraint("uq_contact_scope", "contacts", type_="unique")
    op.create_unique_constraint("uq_contact_user_kind_value", "contacts", ["user_id", "kind", "value"])
    op.drop_constraint("contacts_domain_fk", "contacts", type_="foreignkey")
    op.drop_index(op.f("ix_contacts_domain_id"), table_name="contacts")
    op.drop_column("contacts", "domain_id")
    op.drop_column("domains", "lifecycle_since")
    op.drop_column("domains", "lifecycle")
    op.drop_column("domains", "paused_at")
    op.drop_column("domains", "alerts_paused")
