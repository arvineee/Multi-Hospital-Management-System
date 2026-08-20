from flask import Blueprint, render_template, request, jsonify
from flask_login import login_required, current_user

from app.extensions import db
from app.decorators import permission_required
from app.level_policy import hospital_allows_inpatient
from app.models import (
    Hospital, HOSPITAL_LEVELS, Organization, Role, User, UserHospitalAccess,
    DiagnosisCode, Drug, RadiologyTest, LabTest, InsuranceScheme, Ward, log_action,
)

admin_bp = Blueprint("admin", __name__, template_folder="../templates/admin")


# ---------------------------------------------------------------------------
# Hospital settings — name/logo/contact info, editable per-hospital
# ---------------------------------------------------------------------------

@admin_bp.route("/settings", methods=["GET"])
@login_required
@permission_required("settings.view")
def settings():
    hospital = current_user.hospital
    return render_template("admin/settings.html", hospital=hospital)


@admin_bp.route("/settings", methods=["POST"])
@login_required
@permission_required("settings.edit")
def settings_update():
    hospital = current_user.hospital
    if not hospital:
        return jsonify(success=False, error="Your account isn't tied to a single hospital."), 400

    data = request.get_json(silent=True) or request.form
    hospital.name = data.get("name", hospital.name)
    hospital.address = data.get("address", hospital.address)
    hospital.county = data.get("county", hospital.county)
    hospital.phone = data.get("phone", hospital.phone)
    hospital.email = data.get("email", hospital.email)

    for key in ("currency", "receipt_footer", "default_consultation_fee"):
        if key in data:
            hospital.set_setting(key, data.get(key))

    db.session.commit()
    log_action(current_user, "update", "Hospital", hospital.id, {"fields": list(data.keys())})
    return jsonify(success=True)


# ---------------------------------------------------------------------------
# Hospital / branch management — CEO & superadmin only
# ---------------------------------------------------------------------------

@admin_bp.route("/hospitals", methods=["GET"])
@login_required
@permission_required("hospitals.manage")
def hospitals_list():
    hospitals = Hospital.query.filter_by(organization_id=current_user.organization_id).all()
    return render_template("admin/hospitals.html", hospitals=hospitals, levels=HOSPITAL_LEVELS)


@admin_bp.route("/hospitals", methods=["POST"])
@login_required
@permission_required("hospitals.manage")
def hospitals_create():
    data = request.get_json(silent=True) or request.form
    name = (data.get("name") or "").strip()
    code = (data.get("code") or "").strip().upper()
    level = data.get("level", "Level 4")

    if not name or not code:
        return jsonify(success=False, error="Name and code are required."), 400
    if Hospital.query.filter_by(organization_id=current_user.organization_id, code=code).first():
        return jsonify(success=False, error="That hospital code is already in use in your organization."), 400

    hospital = Hospital(
        organization_id=current_user.organization_id,
        name=name, code=code, level=level,
        address=data.get("address"), county=data.get("county"),
        phone=data.get("phone"), email=data.get("email"),
    )
    db.session.add(hospital)
    db.session.commit()
    log_action(current_user, "create", "Hospital", hospital.id, {"name": name})
    return jsonify(success=True, id=hospital.id)


# ---------------------------------------------------------------------------
# User management — scoped: Hospital Managers only manage their own hospital
# ---------------------------------------------------------------------------

@admin_bp.route("/users", methods=["GET"])
@login_required
@permission_required("users.manage")
def users_list():
    query = User.query.filter_by(organization_id=current_user.organization_id)
    if current_user.role.scope != "organization":
        query = query.filter(User.hospital_id.in_(current_user.accessible_hospital_ids()))
    users = query.all()
    roles = Role.query.order_by(Role.name).all()
    hospitals = Hospital.query.filter(Hospital.id.in_(current_user.accessible_hospital_ids())).all() \
        if current_user.role.scope != "organization" \
        else Hospital.query.filter_by(organization_id=current_user.organization_id).all()
    return render_template("admin/users.html", users=users, roles=roles, hospitals=hospitals)


@admin_bp.route("/users", methods=["POST"])
@login_required
@permission_required("users.manage")
def users_create():
    data = request.get_json(silent=True) or request.form
    username = (data.get("username") or "").strip()
    email = (data.get("email") or "").strip()
    full_name = (data.get("full_name") or "").strip()
    role_id = data.get("role_id")
    hospital_id = data.get("hospital_id") or None
    temp_password = data.get("password") or "ChangeMe123!"

    if not all([username, email, full_name, role_id]):
        return jsonify(success=False, error="Username, email, full name and role are required."), 400
    if User.query.filter((User.username == username) | (User.email == email)).first():
        return jsonify(success=False, error="Username or email already exists."), 400

    role = Role.query.get(role_id)
    if not role:
        return jsonify(success=False, error="Invalid role."), 400

    # a Hospital Manager can only create staff inside hospitals they can access
    if current_user.role.scope != "organization" and hospital_id:
        if int(hospital_id) not in current_user.accessible_hospital_ids():
            return jsonify(success=False, error="You can't assign users outside your hospital(s)."), 403

    user = User(
        organization_id=current_user.organization_id,
        hospital_id=hospital_id,
        role_id=role_id,
        username=username, email=email, full_name=full_name,
        phone=data.get("phone"), department=data.get("department"),
        must_change_password=True,
    )
    user.set_password(temp_password)
    db.session.add(user)
    db.session.commit()
    log_action(current_user, "create", "User", user.id, {"username": username, "role": role.name})
    return jsonify(success=True, id=user.id, temp_password=temp_password)


@admin_bp.route("/users/<int:user_id>/toggle-active", methods=["POST"])
@login_required
@permission_required("users.manage")
def users_toggle_active(user_id):
    user = User.query.get_or_404(user_id)
    if current_user.role.scope != "organization" and user.hospital_id not in current_user.accessible_hospital_ids():
        return jsonify(success=False, error="Not allowed."), 403
    user.is_active = not user.is_active
    db.session.commit()
    log_action(current_user, "update", "User", user.id, {"is_active": user.is_active})
    return jsonify(success=True, is_active=user.is_active)


# ---------------------------------------------------------------------------
# Master catalogs — diagnosis (ICD), drugs, radiology, insurance schemes
# ---------------------------------------------------------------------------

@admin_bp.route("/catalogs", methods=["GET"])
@login_required
@permission_required("catalogs.manage")
def catalogs():
    org_id = current_user.organization_id
    return render_template(
        "admin/catalogs.html",
        diagnoses=DiagnosisCode.query.order_by(DiagnosisCode.code).all(),
        drugs=Drug.query.filter_by(organization_id=org_id).order_by(Drug.name).all(),
        radiology=RadiologyTest.query.filter_by(organization_id=org_id).order_by(RadiologyTest.name).all(),
        lab_tests=LabTest.query.filter_by(organization_id=org_id).order_by(LabTest.name).all(),
        insurance=InsuranceScheme.query.filter_by(organization_id=org_id).order_by(InsuranceScheme.name).all(),
        wards=Ward.query.filter_by(hospital_id=current_user.hospital_id).order_by(Ward.name).all()
        if current_user.hospital_id else [],
        allows_inpatient=hospital_allows_inpatient(current_user.hospital),
    )


@admin_bp.route("/catalogs/diagnosis", methods=["POST"])
@login_required
@permission_required("catalogs.manage")
def catalogs_add_diagnosis():
    # ICD-10 diagnosis codes are shared reference data across every
    # organization on this install — not tenant-specific, unlike the
    # other catalogs below.
    data = request.get_json(silent=True) or request.form
    code = (data.get("code") or "").strip().upper()
    description = (data.get("description") or "").strip()
    if not code or not description:
        return jsonify(success=False, error="Code and description are required."), 400
    if DiagnosisCode.query.filter_by(code=code).first():
        return jsonify(success=False, error="That code already exists."), 400
    item = DiagnosisCode(code=code, description=description, category=data.get("category"))
    db.session.add(item)
    db.session.commit()
    return jsonify(success=True, id=item.id)


@admin_bp.route("/catalogs/drug", methods=["POST"])
@login_required
@permission_required("catalogs.manage")
def catalogs_add_drug():
    data = request.get_json(silent=True) or request.form
    name = (data.get("name") or "").strip()
    if not name:
        return jsonify(success=False, error="Drug name is required."), 400
    item = Drug(
        organization_id=current_user.organization_id,
        name=name, generic_name=data.get("generic_name"),
        form=data.get("form"), strength=data.get("strength"), category=data.get("category"),
    )
    db.session.add(item)
    db.session.commit()
    return jsonify(success=True, id=item.id)


@admin_bp.route("/catalogs/radiology", methods=["POST"])
@login_required
@permission_required("catalogs.manage")
def catalogs_add_radiology():
    data = request.get_json(silent=True) or request.form
    code = (data.get("code") or "").strip().upper()
    name = (data.get("name") or "").strip()
    if not code or not name:
        return jsonify(success=False, error="Code and name are required."), 400
    if RadiologyTest.query.filter_by(organization_id=current_user.organization_id, code=code).first():
        return jsonify(success=False, error="That code already exists."), 400
    item = RadiologyTest(
        organization_id=current_user.organization_id,
        code=code, name=name, modality=data.get("modality"), price=data.get("price") or 0,
    )
    db.session.add(item)
    db.session.commit()
    return jsonify(success=True, id=item.id)


@admin_bp.route("/catalogs/lab-test", methods=["POST"])
@login_required
@permission_required("catalogs.manage")
def catalogs_add_lab_test():
    data = request.get_json(silent=True) or request.form
    code = (data.get("code") or "").strip().upper()
    name = (data.get("name") or "").strip()
    if not code or not name:
        return jsonify(success=False, error="Code and name are required."), 400
    if LabTest.query.filter_by(organization_id=current_user.organization_id, code=code).first():
        return jsonify(success=False, error="That code already exists."), 400
    item = LabTest(
        organization_id=current_user.organization_id,
        code=code, name=name, category=data.get("category"), price=data.get("price") or 0,
    )
    db.session.add(item)
    db.session.commit()
    return jsonify(success=True, id=item.id)


@admin_bp.route("/catalogs/insurance", methods=["POST"])
@login_required
@permission_required("catalogs.manage")
def catalogs_add_insurance():
    data = request.get_json(silent=True) or request.form
    name = (data.get("name") or "").strip()
    code = (data.get("code") or "").strip().upper()
    if not name or not code:
        return jsonify(success=False, error="Name and code are required."), 400
    if InsuranceScheme.query.filter_by(organization_id=current_user.organization_id, code=code).first():
        return jsonify(success=False, error="That code already exists."), 400
    item = InsuranceScheme(
        organization_id=current_user.organization_id,
        name=name, code=code, scheme_type=data.get("scheme_type"),
    )
    db.session.add(item)
    db.session.commit()
    return jsonify(success=True, id=item.id)


@admin_bp.route("/catalogs/ward", methods=["POST"])
@login_required
@permission_required("catalogs.manage")
def catalogs_add_ward():
    if not current_user.hospital_id:
        return jsonify(success=False, error="Wards are set up per hospital — your account has no hospital assigned."), 400
    if not hospital_allows_inpatient(current_user.hospital):
        return jsonify(success=False, error=f"{current_user.hospital.level} facilities don't offer inpatient admission, so wards aren't applicable."), 400
    data = request.get_json(silent=True) or request.form
    name = (data.get("name") or "").strip()
    total_beds = data.get("total_beds") or 0
    if not name:
        return jsonify(success=False, error="Ward name is required."), 400
    try:
        total_beds = int(total_beds)
    except ValueError:
        total_beds = 0
    item = Ward(
        hospital_id=current_user.hospital_id, name=name,
        ward_type=data.get("ward_type"), total_beds=total_beds,
        daily_rate=data.get("daily_rate") or 0,
    )
    db.session.add(item)
    db.session.commit()
    return jsonify(success=True, id=item.id)
