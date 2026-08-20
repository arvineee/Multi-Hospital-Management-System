from flask import Blueprint, request, jsonify, abort
from flask_login import login_required, current_user

from app.extensions import db
from app.decorators import permission_required
from app.models import Admission, Ward, Bed, InpatientVitals, NursingNote, WardTransfer, log_action

inpatient_bp = Blueprint("inpatient", __name__)


def _admission_or_403(admission_id):
    admission = Admission.query.get_or_404(admission_id)
    if admission.hospital_id not in current_user.accessible_hospital_ids():
        abort(403)
    return admission


def _to_int(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _to_float(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


# ---------------------------------------------------------------------------
# Bed management (Admin/Manager sets up a ward's individual beds)
# ---------------------------------------------------------------------------

@inpatient_bp.route("/admin/wards/<int:ward_id>/beds", methods=["POST"])
@login_required
@permission_required("catalogs.manage")
def add_bed(ward_id):
    ward = Ward.query.get_or_404(ward_id)
    if ward.hospital_id != current_user.hospital_id:
        abort(403)

    data = request.get_json(silent=True) or request.form
    label = (data.get("label") or "").strip()
    if not label:
        return jsonify(success=False, error="Bed label is required."), 400
    if Bed.query.filter_by(ward_id=ward.id, label=label).first():
        return jsonify(success=False, error="That bed label already exists in this ward."), 400

    bed = Bed(ward_id=ward.id, label=label, status="Available")
    db.session.add(bed)
    db.session.commit()
    return jsonify(success=True, id=bed.id)


@inpatient_bp.route("/beds/<int:bed_id>/status", methods=["POST"])
@login_required
@permission_required("catalogs.manage")
def update_bed_status(bed_id):
    bed = Bed.query.get_or_404(bed_id)
    if bed.ward.hospital_id != current_user.hospital_id:
        abort(403)

    data = request.get_json(silent=True) or request.form
    status = data.get("status")
    from app.models import BED_STATUSES
    if status not in BED_STATUSES:
        return jsonify(success=False, error="Invalid bed status."), 400
    if status != "Available" and Admission.query.filter_by(bed_id=bed.id, status="Active").first():
        return jsonify(success=False, error="This bed currently has an active patient — discharge or transfer them first."), 400

    bed.status = status
    db.session.commit()
    return jsonify(success=True)


# ---------------------------------------------------------------------------
# Ward transfer — move an active admission to a different ward/bed
# ---------------------------------------------------------------------------

@inpatient_bp.route("/admissions/<int:admission_id>/transfer", methods=["POST"])
@login_required
@permission_required("consultation.create")
def transfer_ward(admission_id):
    admission = _admission_or_403(admission_id)
    if admission.status != "Active":
        return jsonify(success=False, error="Only an active admission can be transferred."), 400

    data = request.get_json(silent=True) or request.form
    to_ward_id = data.get("to_ward_id")
    to_bed_id = data.get("to_bed_id") or None
    reason = data.get("reason")

    if not to_ward_id:
        return jsonify(success=False, error="Select a ward to transfer to."), 400
    to_ward = Ward.query.get(to_ward_id)
    if not to_ward or to_ward.hospital_id != admission.hospital_id:
        return jsonify(success=False, error="Invalid ward."), 400

    to_bed = None
    if to_bed_id:
        to_bed = Bed.query.get(to_bed_id)
        if not to_bed or to_bed.ward_id != to_ward.id:
            return jsonify(success=False, error="Invalid bed for that ward."), 400
        if to_bed.status != "Available":
            return jsonify(success=False, error="That bed isn't available."), 400
    elif to_ward.beds:
        return jsonify(success=False, error="Select a specific bed in that ward."), 400
    elif to_ward.available_beds <= 0:
        return jsonify(success=False, error=f"{to_ward.name} has no available beds."), 400

    transfer = WardTransfer(
        admission_id=admission.id,
        from_ward_id=admission.ward_id, to_ward_id=to_ward.id,
        from_bed_id=admission.bed_id, to_bed_id=to_bed.id if to_bed else None,
        reason=reason, transferred_by_id=current_user.id,
    )
    db.session.add(transfer)

    # free the old bed, occupy the new one
    if admission.bed:
        admission.bed.status = "Available"
    if to_bed:
        to_bed.status = "Occupied"

    admission.ward_id = to_ward.id
    admission.bed_id = to_bed.id if to_bed else None
    admission.bed_number = to_bed.label if to_bed else None

    db.session.commit()
    log_action(current_user, "update", "Admission", admission.id, {"transferred_to_ward": to_ward.name})
    return jsonify(success=True)


# ---------------------------------------------------------------------------
# Inpatient vitals — repeated nursing-round observations over the stay
# ---------------------------------------------------------------------------

@inpatient_bp.route("/admissions/<int:admission_id>/vitals", methods=["POST"])
@login_required
@permission_required("triage.create")
def record_inpatient_vitals(admission_id):
    admission = _admission_or_403(admission_id)
    data = request.get_json(silent=True) or request.form

    vitals = InpatientVitals(
        admission_id=admission.id,
        temperature_c=_to_float(data.get("temperature_c")),
        pulse_bpm=_to_int(data.get("pulse_bpm")),
        bp_systolic=_to_int(data.get("bp_systolic")),
        bp_diastolic=_to_int(data.get("bp_diastolic")),
        respiratory_rate=_to_int(data.get("respiratory_rate")),
        spo2_percent=_to_int(data.get("spo2_percent")),
        notes=data.get("notes"),
        recorded_by_id=current_user.id,
    )
    db.session.add(vitals)
    db.session.commit()
    return jsonify(success=True, id=vitals.id)


# ---------------------------------------------------------------------------
# Nursing notes — free-text ward-round entries over the stay
# ---------------------------------------------------------------------------

@inpatient_bp.route("/admissions/<int:admission_id>/nursing-notes", methods=["POST"])
@login_required
@permission_required("triage.create")
def add_nursing_note(admission_id):
    admission = _admission_or_403(admission_id)
    data = request.get_json(silent=True) or request.form
    note = (data.get("note") or "").strip()
    if not note:
        return jsonify(success=False, error="Note can't be empty."), 400

    entry = NursingNote(admission_id=admission.id, note=note, author_id=current_user.id)
    db.session.add(entry)
    db.session.commit()
    return jsonify(success=True, id=entry.id)
