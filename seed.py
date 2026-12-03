"""Seed script for initial multi-tenant users and sample reports."""

from app import Base, Report, SessionLocal, User, engine, get_password_hash


def init_db() -> None:
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        users_to_seed = [
            ("admin", "adminpass", "admin", 1),
            ("manager_t2", "managerpass", "manager", 2),
            ("user", "userpass", "user", 2),
        ]
        for username, raw_password, role, tenant_id in users_to_seed:
            if not db.query(User).filter(User.username == username).first():
                db.add(
                    User(
                        username=username,
                        hashed_password=get_password_hash(raw_password),
                        role=role,
                        tenant_id=tenant_id,
                        is_active=True,
                    )
                )

        if db.query(Report).count() == 0:
            db.add_all(
                [
                    Report(id=1, title="Relatório Financeiro Tenant 1", content="Dados confidenciais T1", tenant_id=1),
                    Report(id=2, title="Relatório Operacional Tenant 2", content="Dados confidenciais T2", tenant_id=2),
                ]
            )

        db.commit()
    finally:
        db.close()


if __name__ == "__main__":
    init_db()
    print("Database seeded successfully.")
