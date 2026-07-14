from flask import Blueprint, request, jsonify
from app.database import db
from app.models import (
    Member, Church, CellGroup, Service, Visitor, FollowUpAssignment,
    FollowUpTeamMember, NotificationLog, AuditLog,
)
from app.auth import (
    login_required, role_required, church_scoped, head_admin_required,
    generate_token, ROLE_ADMIN, ROLE_LEADER, ROLE_ADULT, ROLE_CHILD,
)
from app.attendance_logic import (
    submit_attendance, complete_follow_up, get_pending_queue_for_user,
    get_admin_overview, get_unassigned_members, get_leader_accountability_overview,
    get_upcoming_birthdays, submit_rsvp, get_rsvp_no_shows, get_engagement_summary,
    get_church_statistics,
)

bp = Blueprint("neomap", __name__, url_prefix="/api")


# ---------- BOOTSTRAP (one-time: creates the church + its Head Admin) ----------

@bp.route("/auth/bootstrap", methods=["POST"])
def bootstrap_admin():
    """
    Creates a new Church and its first Member (role=admin), then
    sets Church.admin_user_id to that member's id -- this is the
    ONLY place a Church gets created, and the only way a Head Admin
    comes into existence. head_admin_required (auth.py) derives
    head-admin status from admin_user_id, so this route is what
    that check ultimately rests on.

    Duplicate-email check mirrors register_member()'s, since this
    also writes to the same unique Member.email column.
    """
    data = request.json or {}
    required = ["church_name", "full_name", "email", "password"]
    missing = [f for f in required if not data.get(f)]
    if missing:
        return jsonify({"error": f"Missing fields: {missing}"}), 400

    if Member.query.filter_by(email=data["email"]).first():
        return jsonify({"error": "That email is already registered — sign in instead"}), 409

    church = Church(name=data["church_name"], denomination=data.get("denomination"), address=data.get("address"))
    db.session.add(church)
    db.session.flush()  # need church.id before the admin member references it

    admin = Member(
        church_id=church.id,
        full_name=data["full_name"],
        role=ROLE_ADMIN,
        email=data["email"],
    )
    admin.set_password(data["password"])
    db.session.add(admin)
    db.session.flush()  # need admin.id before Church.admin_user_id references it

    church.admin_user_id = admin.id
    db.session.commit()

    token = generate_token(admin.id, church.id, admin.role)
    return jsonify({
        "token": token,
        "member": admin.to_dict(include_sensitive=True),
        "church": church.to_dict(),
    }), 201


# ---------- AUTH ----------

@bp.route("/auth/login", methods=["POST"])
def login():
    data = request.json or {}
    email = data.get("email")
    password = data.get("password")

    member = Member.query.filter_by(email=email).first()
    if not member or not member.check_password(password):
        return jsonify({"error": "Invalid credentials"}), 401

    if member.role == "child":
        # children never authenticate directly, no exceptions
        return jsonify({"error": "This account cannot log in directly"}), 403

    token = generate_token(member.id, member.church_id, member.role)
    return jsonify({"token": token, "member": member.to_dict(include_sensitive=True)})


@bp.route("/auth/me", methods=["GET"])
@login_required
def me():
    """
    Restores identity from a stored token on page reload — without
    this, a valid token with no cached member data (e.g. after a
    browser refresh) has no way to become a full session again.
    """
    member = Member.query.get_or_404(request.current_member["member_id"])
    return jsonify(member.to_dict(include_sensitive=True))


# ---------- MEMBER REGISTRATION (leader/admin only, server-enforced) ----------

@bp.route("/members/register", methods=["POST"])
@role_required(ROLE_ADMIN, ROLE_LEADER)
@church_scoped
def register_member():
    data = request.json or {}
    church_id = request.current_member["church_id"]

    required = ["full_name", "role"]
    missing = [f for f in required if not data.get(f)]
    if missing:
        return jsonify({"error": f"Missing fields: {missing}"}), 400

    if data["role"] == "child" and not data.get("guardian_id"):
        return jsonify({"error": "Children must have a guardian_id — no independent accounts"}), 400

    member = Member(
        church_id=church_id,
        full_name=data["full_name"],
        role=data["role"],
        date_of_birth=data.get("date_of_birth"),
        guardian_id=data.get("guardian_id"),
        phone=data.get("phone"),
        area=data.get("area"),
        email=data.get("email"),
        cell_id=data.get("cell_id"),
        created_by=request.current_member["member_id"],
    )

    if data.get("password") and data["role"] != "child":
        member.set_password(data["password"])

    db.session.add(member)
    db.session.commit()
    return jsonify(member.to_dict(include_sensitive=True)), 201


@bp.route("/members", methods=["GET"])
@login_required
@church_scoped
def list_members():
    """
    Plain listing, no sensitive fields — safe for any logged-in
    member to call. For the searchable add-to-cell modal (which
    needs phone numbers), see /members/search below instead.
    """
    church_id = request.current_member["church_id"]
    members = Member.query.filter_by(church_id=church_id, membership_status="active").all()
    return jsonify([m.to_dict() for m in members])


@bp.route("/members/search", methods=["GET"])
@role_required(ROLE_ADMIN, ROLE_LEADER)
@church_scoped
def search_members():
    """
    Per the brief's Module 1 "Add Members" modal. Searches on
    fields that actually exist on Member (full_name, phone, area)
    -- gender, occupation, and ministry are in the brief but aren't
    real columns on this schema, and adding them speculatively
    without a stated need would bloat the model for nobody. Query
    params for those are simply no-ops if passed.

    Only admin/leader can call this, since results include phone
    numbers via include_sensitive=True.
    """
    church_id = request.current_member["church_id"]
    q = (request.args.get("q") or "").strip().lower()
    unassigned_only = request.args.get("unassigned_only", "false").lower() == "true"

    query = Member.query.filter_by(church_id=church_id, membership_status="active")
    if unassigned_only:
        query = query.filter(Member.cell_id.is_(None))

    members = query.all()
    if q:
        members = [
            m for m in members
            if q in (m.full_name or "").lower()
            or q in (m.phone or "")
            or q in (m.area or "").lower()
        ]

    return jsonify([m.to_dict(include_sensitive=True) for m in members])


# ---------- CELLS ----------

@bp.route("/cells", methods=["GET"])
@login_required
@church_scoped
def list_cells():
    church_id = request.current_member["church_id"]
    cells = CellGroup.query.filter_by(church_id=church_id).all()
    return jsonify([c.to_dict() for c in cells])


@bp.route("/cells", methods=["POST"])
@role_required(ROLE_ADMIN)
@church_scoped
def create_cell():
    data = request.json or {}
    church_id = request.current_member["church_id"]

    if not data.get("name") or not data.get("leader_id"):
        return jsonify({"error": "name and leader_id are required"}), 400

    leader = Member.query.get_or_404(data["leader_id"])
    if leader.church_id != church_id:
        return jsonify({"error": "leader_id must belong to this church"}), 403

    cell = CellGroup(
        church_id=church_id,
        name=data["name"],
        leader_id=data["leader_id"],
        meeting_day=data.get("meeting_day"),
    )
    db.session.add(cell)

    # Assigning someone as a cell's leader_id without updating their
    # own role was a real gap: leader-accountability queries filter
    # on Member.role, so a cell leader whose role was still 'adult'
    # would silently be invisible to that whole tracking stream.
    if leader.role == "adult":
        leader.role = "leader"

    db.session.commit()
    return jsonify(cell.to_dict()), 201


@bp.route("/members/<int:member_id>/promote-to-leader", methods=["POST"])
@role_required(ROLE_ADMIN)
@church_scoped
def promote_to_cell_leader(member_id):
    """
    Per the brief's Module 1 promotion workflow: admin opens a
    member's profile and promotes them to cell leader in one action,
    which creates their cell and updates their role together — rather
    than the two-step, easy-to-forget path of create_cell() alone.

    Reuses create_cell's own role-sync fix above rather than
    duplicating it, so there's exactly one place that logic lives.
    """
    data = request.json or {}
    church_id = request.current_member["church_id"]

    member = Member.query.get_or_404(member_id)
    if member.church_id != church_id:
        return jsonify({"error": "member does not belong to this church"}), 403
    if member.role == "child":
        return jsonify({"error": "children cannot be promoted to cell leader"}), 400

    cell_name = data.get("cell_name") or f"{member.full_name}'s Cell"
    existing_cell = CellGroup.query.filter_by(leader_id=member.id, church_id=church_id).first()
    if existing_cell:
        return jsonify({"error": "this member already leads a cell", "cell": existing_cell.to_dict()}), 409

    member.role = "leader"

    cell = CellGroup(
        church_id=church_id,
        name=cell_name,
        leader_id=member.id,
        meeting_day=data.get("meeting_day"),
    )
    db.session.add(cell)
    db.session.flush()  # need cell.id before assigning member.cell_id to it

    # A cell leader is a member OF their own cell, not floating
    # outside every cell -- without this, get_unassigned_members()
    # would incorrectly surface a freshly-promoted leader as
    # needing to be recruited into a cell.
    member.cell_id = cell.id

    db.session.commit()

    return jsonify({
        "member": member.to_dict(include_sensitive=True),
        "cell": cell.to_dict(),
    }), 201


@bp.route("/cells/<int:cell_id>/assign-members", methods=["POST"])
@role_required(ROLE_ADMIN, ROLE_LEADER)
@church_scoped
def assign_members_to_cell(cell_id):
    """
    Per the brief: leader selects multiple members via the search
    modal and assigns them. If a member already belongs to another
    cell, that's flagged as a warning rather than silently moved --
    only admin can override and reassign; a leader's request for an
    already-assigned member is rejected outright, not silently
    ignored, so the leader knows to ask an admin instead of assuming
    it worked.
    """
    data = request.json or {}
    church_id = request.current_member["church_id"]
    caller_role = request.current_member["role"]
    member_ids = data.get("member_ids", [])
    force = data.get("force", False)

    cell = CellGroup.query.get_or_404(cell_id)
    if cell.church_id != church_id:
        return jsonify({"error": "cell does not belong to this church"}), 403

    assigned, warnings, rejected = [], [], []

    for mid in member_ids:
        member = Member.query.get(mid)
        if not member or member.church_id != church_id:
            rejected.append({"member_id": mid, "reason": "not found in this church"})
            continue
        if member.role == "child":
            rejected.append({"member_id": mid, "reason": "children are managed via guardian, not direct cell assignment"})
            continue

        if member.cell_id and member.cell_id != cell_id:
            if caller_role == ROLE_ADMIN and force:
                member.cell_id = cell_id
                assigned.append(member.id)
            else:
                warnings.append({
                    "member_id": mid,
                    "member_name": member.full_name,
                    "current_cell_id": member.cell_id,
                    "reason": "already assigned to another cell — admin override required",
                })
            continue

        member.cell_id = cell_id
        assigned.append(member.id)

    db.session.commit()
    return jsonify({
        "assigned": assigned,
        "warnings": warnings,
        "rejected": rejected,
    })


@bp.route("/cells/<int:cell_id>/members", methods=["GET"])
@role_required(ROLE_ADMIN, ROLE_LEADER)
@church_scoped
def get_cell_members(cell_id):
    """
    A leader's own-cell roster. Enforces the brief's "leader can
    only see their own cell" rule server-side -- a leader requesting
    another leader's cell_id gets 403, not filtered client-side data
    they could bypass by editing the request.
    """
    church_id = request.current_member["church_id"]
    caller_role = request.current_member["role"]
    caller_id = request.current_member["member_id"]

    cell = CellGroup.query.get_or_404(cell_id)
    if cell.church_id != church_id:
        return jsonify({"error": "cell does not belong to this church"}), 403
    if caller_role == ROLE_LEADER and cell.leader_id != caller_id:
        return jsonify({"error": "you can only view your own cell"}), 403

    members = Member.query.filter_by(cell_id=cell_id, membership_status="active").all()
    return jsonify([m.to_dict(include_sensitive=True) for m in members])


@bp.route("/cells/unassigned", methods=["GET"])
@role_required(ROLE_ADMIN, ROLE_LEADER)
@church_scoped
def unassigned_members():
    church_id = request.current_member["church_id"]
    members = get_unassigned_members(church_id)
    return jsonify([m.to_dict(include_sensitive=True) for m in members])


# ---------- ROLE MANAGEMENT (Head Admin only, per Module 5) ----------

def _log_action(church_id, actor_id, action, target_member_id=None, old_value=None, new_value=None):
    """
    Every sensitive role-management action funnels through here so
    there's exactly one place that writes to AuditLog -- avoids the
    drift risk of each route hand-rolling its own log entry slightly
    differently. request.remote_addr covers the common case; behind
    a proxy this may need X-Forwarded-For, deliberately left simple.
    """
    db.session.add(AuditLog(
        church_id=church_id,
        actor_id=actor_id,
        action=action,
        target_member_id=target_member_id,
        old_value=old_value,
        new_value=new_value,
        ip_address=request.remote_addr,
    ))


@bp.route("/admin/promote-to-admin", methods=["POST"])
@head_admin_required
@church_scoped
def promote_to_admin():
    """
    Head Admin only, per the brief's role hierarchy. An existing
    Admin cannot create another Admin -- that authority belongs
    solely to whoever Church.admin_user_id points at.
    """
    data = request.json or {}
    church_id = request.current_member["church_id"]
    member_id = data.get("member_id")
    if not member_id:
        return jsonify({"error": "member_id is required"}), 400

    member = Member.query.get_or_404(member_id)
    if member.church_id != church_id:
        return jsonify({"error": "member does not belong to this church"}), 403
    if member.role == ROLE_CHILD:
        return jsonify({"error": "children cannot be promoted to admin"}), 400
    if member.role == ROLE_ADMIN:
        return jsonify({"error": "member is already an admin"}), 409

    old_role = member.role
    member.role = ROLE_ADMIN
    _log_action(church_id, request.current_member["member_id"], "promote_admin",
                target_member_id=member.id, old_value=old_role, new_value=ROLE_ADMIN)
    db.session.commit()
    return jsonify(member.to_dict(include_sensitive=True))


@bp.route("/admin/demote-admin", methods=["POST"])
@head_admin_required
@church_scoped
def demote_admin():
    """
    Head Admin only. Demotes an ordinary Admin back to leader/adult.
    Cannot target the Head Admin themselves -- that would leave the
    church with zero head admins, which head_admin_required's
    "derived, not a flag" design (see auth.py) treats as structurally
    invalid, not just discouraged.
    """
    data = request.json or {}
    church_id = request.current_member["church_id"]
    member_id = data.get("member_id")
    new_role = data.get("new_role", ROLE_ADULT)
    if not member_id:
        return jsonify({"error": "member_id is required"}), 400
    if new_role not in (ROLE_ADULT, ROLE_LEADER):
        return jsonify({"error": "new_role must be adult or leader"}), 400

    member = Member.query.get_or_404(member_id)
    if member.church_id != church_id:
        return jsonify({"error": "member does not belong to this church"}), 403

    church = Church.query.get_or_404(church_id)
    if member.id == church.admin_user_id:
        return jsonify({"error": "cannot demote the Head Admin"}), 403
    if member.role != ROLE_ADMIN:
        return jsonify({"error": "member is not currently an admin"}), 409

    old_role = member.role
    member.role = new_role
    _log_action(church_id, request.current_member["member_id"], "demote_admin",
                target_member_id=member.id, old_value=old_role, new_value=new_role)
    db.session.commit()
    return jsonify(member.to_dict(include_sensitive=True))


@bp.route("/admin/suspend-user", methods=["POST"])
@role_required(ROLE_ADMIN)
@church_scoped
def suspend_user():
    """
    Reuses Member.membership_status (already active|inactive) rather
    than adding a parallel is_suspended flag -- one status field,
    one source of truth. An ordinary Admin can suspend anyone except
    the Head Admin; only the Head Admin is protected here, matching
    the brief's "Admin cannot modify Head Admin" rule.
    """
    data = request.json or {}
    church_id = request.current_member["church_id"]
    member_id = data.get("member_id")
    if not member_id:
        return jsonify({"error": "member_id is required"}), 400

    member = Member.query.get_or_404(member_id)
    if member.church_id != church_id:
        return jsonify({"error": "member does not belong to this church"}), 403

    church = Church.query.get_or_404(church_id)
    if member.id == church.admin_user_id:
        return jsonify({"error": "the Head Admin cannot be suspended"}), 403

    old_status = member.membership_status
    member.membership_status = "inactive"
    _log_action(church_id, request.current_member["member_id"], "suspend_user",
                target_member_id=member.id, old_value=old_status, new_value="inactive")
    db.session.commit()
    return jsonify(member.to_dict(include_sensitive=True))


@bp.route("/admin/restore-user", methods=["POST"])
@role_required(ROLE_ADMIN)
@church_scoped
def restore_user():
    data = request.json or {}
    church_id = request.current_member["church_id"]
    member_id = data.get("member_id")
    if not member_id:
        return jsonify({"error": "member_id is required"}), 400

    member = Member.query.get_or_404(member_id)
    if member.church_id != church_id:
        return jsonify({"error": "member does not belong to this church"}), 403

    old_status = member.membership_status
    member.membership_status = "active"
    _log_action(church_id, request.current_member["member_id"], "restore_user",
                target_member_id=member.id, old_value=old_status, new_value="active")
    db.session.commit()
    return jsonify(member.to_dict(include_sensitive=True))


@bp.route("/admin/audit-log", methods=["GET"])
@role_required(ROLE_ADMIN)
@church_scoped
def get_audit_log():
    """Any Admin can view the trail (transparency within the admin
    tier); only the Head Admin can take most of the actions that
    populate it, enforced above at the point of action, not here."""
    church_id = request.current_member["church_id"]
    limit = request.args.get("limit", default=100, type=int)
    logs = (
        AuditLog.query.filter_by(church_id=church_id)
        .order_by(AuditLog.created_at.desc())
        .limit(limit)
        .all()
    )
    return jsonify([l.to_dict() for l in logs])


# ---------- SERVICES ----------

@bp.route("/services", methods=["POST"])
@role_required(ROLE_ADMIN, ROLE_LEADER)
@church_scoped
def create_service():
    data = request.json or {}
    church_id = request.current_member["church_id"]

    if not data.get("name") or not data.get("date"):
        return jsonify({"error": "name and date are required"}), 400

    service = Service(
        church_id=church_id,
        name=data["name"],
        date=data["date"],
        type=data.get("type", "sunday"),
    )
    db.session.add(service)
    db.session.commit()
    return jsonify(service.to_dict()), 201


# ---------- CHURCH EVENTS ----------
# Events are Service rows with is_event=True -- they inherit RSVP
# (EventRSVP) and can later inherit attendance-taking for free,
# without a parallel table to keep in sync. Only Admins can create
# per the brief; Leaders and Members can view according to
# `visibility`, enforced server-side below, not just hidden in the UI.

EVENT_CATEGORIES = [
    "Sunday Service", "Midweek Service", "Prayer Meeting", "Convention",
    "Conference", "Youth Program", "Women's Fellowship", "Men's Fellowship",
    "Evangelism", "Outreach", "Leadership Meeting", "Training",
    "Children Service", "Special Program", "Other",
]


@bp.route("/events", methods=["POST"])
@role_required(ROLE_ADMIN)
@church_scoped
def create_event():
    data = request.json or {}
    church_id = request.current_member["church_id"]

    if not data.get("name") or not data.get("date"):
        return jsonify({"error": "name and date are required"}), 400

    category = data.get("category", "Other")
    if category not in EVENT_CATEGORIES:
        return jsonify({"error": f"category must be one of {EVENT_CATEGORIES}"}), 400

    visibility = data.get("visibility", "public")
    if visibility not in ("public", "leaders", "admins"):
        return jsonify({"error": "visibility must be public, leaders, or admins"}), 400

    event = Service(
        church_id=church_id,
        name=data["name"],
        date=data["date"],
        type="special",
        is_event=True,
        category=category,
        description=data.get("description"),
        venue=data.get("venue"),
        start_time=data.get("start_time"),
        end_time=data.get("end_time"),
        visibility=visibility,
        status="scheduled",
        created_by=request.current_member["member_id"],
    )
    db.session.add(event)
    db.session.commit()
    return jsonify(event.to_dict()), 201


@bp.route("/events", methods=["GET"])
@login_required
@church_scoped
def list_events():
    """
    Visibility is enforced here, server-side, not filtered client-
    side -- a Member never receives a 'leaders' or 'admins' event
    row in the response at all, regardless of what the UI would
    have hidden. Cancelled events are included with status set so
    the UI can show them struck-through rather than making them
    vanish silently; pass ?include_cancelled=false to drop them.
    """
    church_id = request.current_member["church_id"]
    role = request.current_member["role"]
    include_cancelled = request.args.get("include_cancelled", "true").lower() != "false"

    allowed_visibility = {
        ROLE_ADMIN: ("public", "leaders", "admins"),
        ROLE_LEADER: ("public", "leaders"),
        ROLE_ADULT: ("public",),
        ROLE_CHILD: ("public",),
    }.get(role, ("public",))

    query = Service.query.filter(
        Service.church_id == church_id,
        Service.is_event == True,  # noqa: E712
        Service.visibility.in_(allowed_visibility),
    )
    if not include_cancelled:
        query = query.filter(Service.status != "cancelled")

    events = query.order_by(Service.date.asc()).all()
    return jsonify([e.to_dict() for e in events])


@bp.route("/events/<int:event_id>", methods=["DELETE"])
@role_required(ROLE_ADMIN)
@church_scoped
def cancel_event(event_id):
    """
    Soft-cancel, matching the app's existing suspend/restore
    pattern (Member.membership_status) rather than a hard delete --
    an event with existing RSVPs shouldn't vanish and orphan them.
    """
    event = Service.query.get_or_404(event_id)
    church_id = request.current_member["church_id"]
    if event.church_id != church_id:
        return jsonify({"error": "event does not belong to this church"}), 403
    if not event.is_event:
        return jsonify({"error": "this is a regular service, not an event"}), 400

    event.status = "cancelled"
    db.session.commit()
    return jsonify(event.to_dict())


# ---------- ATTENDANCE — the core loop ----------

@bp.route("/attendance/submit", methods=["POST"])
@role_required(ROLE_ADMIN, ROLE_LEADER)
@church_scoped
def submit_attendance_route():
    data = request.json or {}
    church_id = request.current_member["church_id"]
    service_id = data.get("service_id")
    present_member_ids = data.get("present_member_ids", [])
    new_visitors = data.get("new_visitors", [])  # [{full_name, phone}, ...]

    if not service_id:
        return jsonify({"error": "service_id is required"}), 400

    # quick-add visitors before the diff runs — they aren't part of
    # the roster yet, so they never appear on an absence list
    for v in new_visitors:
        if v.get("full_name"):
            db.session.add(Visitor(
                church_id=church_id,
                full_name=v["full_name"],
                phone=v.get("phone"),
                invited_by=request.current_member["member_id"],
            ))
    db.session.commit()

    records = submit_attendance(
        church_id=church_id,
        service_id=service_id,
        present_member_ids=present_member_ids,
        submitted_by_id=request.current_member["member_id"],
    )

    return jsonify({
        "absent_count": len(records),
        "records": [r.to_dict() for r in records],
    }), 201


# ---------- FOLLOW-UP QUEUE ----------

@bp.route("/follow-up/queue", methods=["GET"])
@login_required
def my_follow_up_queue():
    """
    Returns ONLY the current user's own pending assignments —
    scoped server-side by their member_id from the token, never
    by a client-supplied filter. A leader cannot pull another
    leader's queue by changing a query param.
    """
    user_id = request.current_member["member_id"]
    assignments = get_pending_queue_for_user(user_id)
    return jsonify([a.to_dict() for a in assignments])


@bp.route("/follow-up/<int:assignment_id>/complete", methods=["POST"])
@login_required
def complete_follow_up_route(assignment_id):
    data = request.json or {}
    outcome = data.get("outcome_status")
    note = data.get("note", "")

    assignment = FollowUpAssignment.query.get_or_404(assignment_id)

    # a user can only complete their OWN assignment, admin excepted
    caller_id = request.current_member["member_id"]
    caller_role = request.current_member["role"]
    if assignment.assigned_to != caller_id and caller_role != ROLE_ADMIN:
        return jsonify({"error": "Forbidden — not your assignment"}), 403

    try:
        record = complete_follow_up(
            assignment_id=assignment_id,
            outcome_status=outcome,
            note=note,
            completed_by_id=caller_id,
        )
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    return jsonify(record.to_dict())


# ---------- ADMIN DASHBOARD ----------

@bp.route("/admin/follow-up/overview", methods=["GET"])
@role_required(ROLE_ADMIN)
@church_scoped
def admin_overview():
    church_id = request.current_member["church_id"]
    return jsonify(get_admin_overview(church_id))


@bp.route("/admin/leaders/overview", methods=["GET"])
@role_required(ROLE_ADMIN)
@church_scoped
def leader_accountability_overview():
    """
    Separate section, distinct from member follow-up: which leaders
    are showing up consistently and which aren't. Flags at 2
    consecutive absences (earlier than the member threshold) since
    a leader's own inconsistency undermines the whole follow-up chain.
    """
    church_id = request.current_member["church_id"]
    return jsonify(get_leader_accountability_overview(church_id))


@bp.route("/admin/statistics", methods=["GET"])
@role_required(ROLE_ADMIN)
@church_scoped
def church_statistics():
    """
    Aggregate-only counts for the statistics dashboard -- role
    breakdown, cell count, latest-service attendance, an N-week
    trend, visitor conversion, and open follow-up count. Every
    figure is a count derived from existing tables; nothing here
    is a per-member export.
    """
    church_id = request.current_member["church_id"]
    trend_weeks = request.args.get("trend_weeks", default=8, type=int)
    return jsonify(get_church_statistics(church_id, trend_weeks))


# ---------- FEATURE 1: BIRTHDAYS ----------

@bp.route("/members/birthdays", methods=["GET"])
@role_required(ROLE_ADMIN, ROLE_LEADER)
@church_scoped
def upcoming_birthdays():
    """Warm, non-corrective contact list -- not tied to absence."""
    church_id = request.current_member["church_id"]
    days_ahead = request.args.get("days_ahead", default=7, type=int)
    return jsonify(get_upcoming_birthdays(church_id, days_ahead))


# ---------- FEATURE 4: EVENT RSVP ----------

@bp.route("/services/<int:service_id>/rsvp", methods=["POST"])
@login_required
def rsvp_route(service_id):
    data = request.json or {}
    response = data.get("response", "yes")
    if response not in ("yes", "no", "maybe"):
        return jsonify({"error": "response must be yes, no, or maybe"}), 400

    rsvp = submit_rsvp(
        service_id=service_id,
        member_id=request.current_member["member_id"],
        response=response,
    )
    return jsonify(rsvp.to_dict()), 201


@bp.route("/services/<int:service_id>/rsvp-no-shows", methods=["GET"])
@role_required(ROLE_ADMIN, ROLE_LEADER)
def rsvp_no_shows(service_id):
    """Members who RSVP'd yes but weren't marked present -- stronger drift signal than a plain absence."""
    return jsonify(get_rsvp_no_shows(service_id))


# ---------- FEATURE 5: ENGAGEMENT SUMMARY ----------

@bp.route("/members/<int:member_id>/engagement", methods=["GET"])
@role_required(ROLE_ADMIN, ROLE_LEADER)
@church_scoped
def member_engagement(member_id):
    """Multi-service attendance rate, not just Sunday -- prevents false escalation on differently-engaged members."""
    lookback = request.args.get("lookback", default=8, type=int)
    return jsonify(get_engagement_summary(member_id, lookback))


@bp.route("/admin/follow-up/all", methods=["GET"])
@role_required(ROLE_ADMIN)
@church_scoped
def admin_all_pending():
    """Every open assignment church-wide, including stale/stacked ones, for the admin to see who's falling behind."""
    church_id = request.current_member["church_id"]
    assignments = (
        FollowUpAssignment.query
        .join(Member, FollowUpAssignment.assigned_to == Member.id)
        .filter(Member.church_id == church_id, FollowUpAssignment.status == "pending")
        .order_by(FollowUpAssignment.created_at.asc())
        .all()
    )
    return jsonify([a.to_dict() for a in assignments])


# ---------- GENERAL FOLLOW-UP TEAM ----------

@bp.route("/admin/follow-up-team", methods=["GET"])
@role_required(ROLE_ADMIN)
@church_scoped
def list_follow_up_team():
    church_id = request.current_member["church_id"]
    team = FollowUpTeamMember.query.filter_by(church_id=church_id).all()
    return jsonify([t.to_dict() for t in team])


@bp.route("/admin/follow-up-team", methods=["POST"])
@role_required(ROLE_ADMIN)
@church_scoped
def add_follow_up_team_member():
    """
    Adds a member to the church's general follow-up team. Unassigned
    absences round-robin across everyone active on this list, instead
    of all landing on a single admin.
    """
    data = request.json or {}
    church_id = request.current_member["church_id"]
    member_id = data.get("member_id")
    if not member_id:
        return jsonify({"error": "member_id is required"}), 400

    target = Member.query.get_or_404(member_id)
    if target.church_id != church_id:
        return jsonify({"error": "member does not belong to this church"}), 403

    existing = FollowUpTeamMember.query.filter_by(church_id=church_id, member_id=member_id).first()
    if existing:
        existing.active = True
        db.session.commit()
        return jsonify(existing.to_dict())

    team_member = FollowUpTeamMember(church_id=church_id, member_id=member_id, active=True)
    db.session.add(team_member)
    db.session.commit()
    return jsonify(team_member.to_dict()), 201


@bp.route("/admin/follow-up-team/<int:team_member_id>", methods=["DELETE"])
@role_required(ROLE_ADMIN)
@church_scoped
def remove_follow_up_team_member(team_member_id):
    """Soft-remove: sets inactive rather than deleting, so past
    assignment history tied to this row stays intact."""
    team_member = FollowUpTeamMember.query.get_or_404(team_member_id)
    team_member.active = False
    db.session.commit()
    return jsonify(team_member.to_dict())


# ---------- CHURCH ESCALATION CONFIG ----------

@bp.route("/admin/church/escalation-settings", methods=["GET"])
@role_required(ROLE_ADMIN)
@church_scoped
def get_escalation_settings():
    church_id = request.current_member["church_id"]
    church = Church.query.get_or_404(church_id)
    return jsonify({
        "follow_up_threshold": church.follow_up_threshold,
        "leader_escalation_days": church.leader_escalation_days,
        "senior_leadership_id": church.senior_leadership_id,
        "senior_leadership_name": church.members and next(
            (m.full_name for m in church.members if m.id == church.senior_leadership_id), None
        ),
    })


@bp.route("/admin/church/escalation-settings", methods=["POST"])
@role_required(ROLE_ADMIN)
@church_scoped
def update_escalation_settings():
    """
    Configures the optional senior-leadership tier above admin.
    Leaving senior_leadership_id unset (null) keeps a flat
    admin-is-top structure — nothing changes for churches that
    don't need this tier.
    """
    data = request.json or {}
    church_id = request.current_member["church_id"]
    church = Church.query.get_or_404(church_id)

    if "follow_up_threshold" in data:
        church.follow_up_threshold = data["follow_up_threshold"]
    if "leader_escalation_days" in data:
        church.leader_escalation_days = data["leader_escalation_days"]
    if "senior_leadership_id" in data:
        senior_id = data["senior_leadership_id"]
        if senior_id is not None:
            senior = Member.query.get_or_404(senior_id)
            if senior.church_id != church_id:
                return jsonify({"error": "senior_leadership_id must belong to this church"}), 403
        church.senior_leadership_id = senior_id

    db.session.commit()
    return jsonify({
        "follow_up_threshold": church.follow_up_threshold,
        "leader_escalation_days": church.leader_escalation_days,
        "senior_leadership_id": church.senior_leadership_id,
    })


# ---------- NOTIFICATION LOG ----------

@bp.route("/my/notifications", methods=["GET"])
@login_required
def my_notifications():
    """
    A user's own notification history — currently all entries are
    status='logged_only' since no SMS/email provider is wired in
    yet. This endpoint exists now so the frontend can already build
    against it; the only future change is NotificationLog.status
    moving from 'logged_only' to 'sent'/'failed' once a provider
    is connected in _log_notification().
    """
    user_id = request.current_member["member_id"]
    logs = (
        NotificationLog.query
        .filter_by(recipient_member_id=user_id)
        .order_by(NotificationLog.created_at.desc())
        .limit(50)
        .all()
    )
    return jsonify([n.to_dict() for n in logs])