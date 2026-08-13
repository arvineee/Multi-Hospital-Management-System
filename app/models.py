import datetime
import json

from flask_login import UserMixin
from werkzeug.security import generate_password_hash, check_password_hash

from app.extensions import db


def now():
    return datetime.datetime.utcnow()


# ---------------------------------------------------------------------------
# Organization / Hospital
# ---------------------------------------------------------------------------

class Organization(db.Model):
    """Top-level owner. A CEO sits at this level and can see every hospital
    (branch) that belongs to their organization."""
    __tablename__ = "organizations"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(150), nullable=False)
    created_at = db.Column(db.DateTime, default=now)

    hospitals = db.relationship("Hospital", backref="organization", lazy=True)
    users = db.relationship("User", backref="organization", lazy=True)


HOSPITAL_LEVELS = ["Level 1", "Level 2", "Level 3", "Level 4", "Level 5", "Level 6"]


class Hospital(db.Model):
    """A single facility/branch. Every clinical & operational record is
    scoped to a hospital_id so data never leaks across facilities."""
    __tablename__ = "hospitals"
    __table_args__ = (db.UniqueConstraint("organization_id", "code", name="uq_hospital_code_per_org"),)

    id = db.Column(db.Integer, primary_key=True)
    organization_id = db.Column(db.Integer, db.ForeignKey("organizations.id"), nullable=False)

    name = db.Column(db.String(150), nullable=False)
    code = db.Column(db.String(20), nullable=False)  # short internal code, used in patient IDs — unique per organization, not globally
    level = db.Column(db.String(20), nullable=False, default="Level 4")

    address = db.Column(db.String(255))
    county = db.Column(db.String(100))
    phone = db.Column(db.String(30))
    email = db.Column(db.String(120))
    logo_path = db.Column(db.String(255))

    # facility-specific settings that admins can change without touching code
    settings_json = db.Column(db.Text, default="{}")

    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=now)

    users = db.relationship("User", backref="hospital", lazy=True)

    def get_setting(self, key, default=None):
        try:
            data = json.loads(self.settings_json or "{}")
        except (TypeError, ValueError):
            data = {}
        return data.get(key, default)

    def set_setting(self, key, value):
        try:
            data = json.loads(self.settings_json or "{}")
        except (TypeError, ValueError):
            data = {}
        data[key] = value
        self.settings_json = json.dumps(data)


# ---------------------------------------------------------------------------
# Roles & Permissions (RBAC)
# ---------------------------------------------------------------------------

role_permissions = db.Table(
    "role_permissions",
    db.Column("role_id", db.Integer, db.ForeignKey("roles.id"), primary_key=True),
    db.Column("permission_id", db.Integer, db.ForeignKey("permissions.id"), primary_key=True),
)


class Permission(db.Model):
    __tablename__ = "permissions"

    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String(80), unique=True, nullable=False)  # e.g. 'pharmacy.dispense'
    module = db.Column(db.String(50), nullable=False)  # e.g. 'pharmacy'
    description = db.Column(db.String(200))


class Role(db.Model):
    __tablename__ = "roles"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(50), unique=True, nullable=False)
    description = db.Column(db.String(200))

    # scope determines what a user with this role is allowed to "see"
    # 'organization' = all hospitals in the org (CEO)
    # 'hospital'      = only their assigned hospital (Hospital Manager, staff)
    # 'department'    = only their assigned hospital + their own records (default clinical staff)
    scope = db.Column(db.String(20), default="department")

    is_system = db.Column(db.Boolean, default=True)  # system roles can't be deleted from UI

    permissions = db.relationship(
        "Permission", secondary=role_permissions, backref="roles", lazy="subquery"
    )
    users = db.relationship("User", backref="role", lazy=True)

    def has_permission(self, code):
        return any(p.code == code for p in self.permissions)


# ---------------------------------------------------------------------------
# Users
# ---------------------------------------------------------------------------

class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    organization_id = db.Column(db.Integer, db.ForeignKey("organizations.id"), nullable=False)
    hospital_id = db.Column(db.Integer, db.ForeignKey("hospitals.id"), nullable=True)  # null for CEO
    role_id = db.Column(db.Integer, db.ForeignKey("roles.id"), nullable=False)

    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    full_name = db.Column(db.String(150), nullable=False)
    phone = db.Column(db.String(30))
    department = db.Column(db.String(80))

    is_active = db.Column(db.Boolean, default=True)
    must_change_password = db.Column(db.Boolean, default=True)
    last_login = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, default=now)

    def set_password(self, raw_password):
        self.password_hash = generate_password_hash(raw_password)

    def check_password(self, raw_password):
        return check_password_hash(self.password_hash, raw_password)

    def has_permission(self, code):
        return self.role.has_permission(code) if self.role else False

    def accessible_hospital_ids(self):
        """Returns the list of hospital IDs this user is allowed to view."""
        if self.role.scope == "organization":
            return [h.id for h in Hospital.query.filter_by(organization_id=self.organization_id).all()]
        extra = [uha.hospital_id for uha in self.extra_hospital_access]
        ids = set(extra)
        if self.hospital_id:
            ids.add(self.hospital_id)
        return list(ids)

    def __repr__(self):
        return f"<User {self.username} ({self.role.name if self.role else '-'})>"


class UserHospitalAccess(db.Model):
    """Lets a Hospital Manager who oversees more than one branch see all of
    them, without granting full organization-wide (CEO) scope."""
    __tablename__ = "user_hospital_access"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    hospital_id = db.Column(db.Integer, db.ForeignKey("hospitals.id"), nullable=False)

    user = db.relationship("User", backref="extra_hospital_access")
    hospital = db.relationship("Hospital")


# ---------------------------------------------------------------------------
# Audit log — required for medical-legal traceability
# ---------------------------------------------------------------------------

class AuditLog(db.Model):
    __tablename__ = "audit_logs"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=True)
    hospital_id = db.Column(db.Integer, db.ForeignKey("hospitals.id"), nullable=True)

    action = db.Column(db.String(50), nullable=False)  # create/update/delete/login/dispense...
    model_name = db.Column(db.String(80))
    record_id = db.Column(db.Integer)
    details = db.Column(db.Text)
    ip_address = db.Column(db.String(45))
    timestamp = db.Column(db.DateTime, default=now)

    user = db.relationship("User")
    hospital = db.relationship("Hospital")


def log_action(user, action, model_name=None, record_id=None, details=None, ip_address=None):
    entry = AuditLog(
        user_id=user.id if user and user.is_authenticated else None,
        hospital_id=getattr(user, "hospital_id", None),
        action=action,
        model_name=model_name,
        record_id=record_id,
        details=json.dumps(details) if isinstance(details, (dict, list)) else details,
        ip_address=ip_address,
    )
    db.session.add(entry)
    db.session.commit()


# ---------------------------------------------------------------------------
# Master catalogs (admin-managed, shared across the whole system)
# ---------------------------------------------------------------------------

class DiagnosisCode(db.Model):
    """ICD-10 style diagnosis catalog used by the consultation dropdown."""
    __tablename__ = "diagnosis_codes"

    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String(10), unique=True, nullable=False)
    description = db.Column(db.String(255), nullable=False)
    category = db.Column(db.String(100))
    is_active = db.Column(db.Boolean, default=True)


class Drug(db.Model):
    """Formulary used by the prescription dropdown. Scoped per organization
    so unrelated hospital groups manage entirely separate formularies."""
    __tablename__ = "drugs"

    id = db.Column(db.Integer, primary_key=True)
    organization_id = db.Column(db.Integer, db.ForeignKey("organizations.id"), nullable=False)
    name = db.Column(db.String(150), nullable=False)
    generic_name = db.Column(db.String(150))
    form = db.Column(db.String(50))       # tablet, syrup, injection...
    strength = db.Column(db.String(50))   # 500mg, 250mg/5ml...
    category = db.Column(db.String(100))  # antibiotic, analgesic...
    is_active = db.Column(db.Boolean, default=True)


class RadiologyTest(db.Model):
    """Imaging catalog used by the radiology order dropdown. Scoped per
    organization — one hospital group's custom test doesn't leak into
    another's."""
    __tablename__ = "radiology_tests"
    __table_args__ = (db.UniqueConstraint("organization_id", "code", name="uq_radiology_code_per_org"),)

    id = db.Column(db.Integer, primary_key=True)
    organization_id = db.Column(db.Integer, db.ForeignKey("organizations.id"), nullable=False)
    code = db.Column(db.String(20), nullable=False)
    name = db.Column(db.String(150), nullable=False)
    modality = db.Column(db.String(50))  # X-Ray, Ultrasound, CT, MRI
    price = db.Column(db.Float, default=0)
    is_active = db.Column(db.Boolean, default=True)


class LabTest(db.Model):
    """Lab test catalog used by the lab order dropdown. Scoped per
    organization."""
    __tablename__ = "lab_tests"
    __table_args__ = (db.UniqueConstraint("organization_id", "code", name="uq_labtest_code_per_org"),)

    id = db.Column(db.Integer, primary_key=True)
    organization_id = db.Column(db.Integer, db.ForeignKey("organizations.id"), nullable=False)
    code = db.Column(db.String(20), nullable=False)
    name = db.Column(db.String(150), nullable=False)
    category = db.Column(db.String(50))  # Hematology, Chemistry, Microbiology...
    price = db.Column(db.Float, default=0)
    is_active = db.Column(db.Boolean, default=True)


class InsuranceScheme(db.Model):
    """Insurance/NHIF-SHA schemes used at billing time. Scoped per
    organization — each hospital group contracts its own set of schemes."""
    __tablename__ = "insurance_schemes"
    __table_args__ = (db.UniqueConstraint("organization_id", "code", name="uq_insurance_code_per_org"),)

    id = db.Column(db.Integer, primary_key=True)
    organization_id = db.Column(db.Integer, db.ForeignKey("organizations.id"), nullable=False)
    name = db.Column(db.String(150), nullable=False)
    code = db.Column(db.String(30), nullable=False)
    scheme_type = db.Column(db.String(50))  # NHIF/SHA, Private, Corporate
    is_active = db.Column(db.Boolean, default=True)


# ---------------------------------------------------------------------------
# Patients & Visits
# ---------------------------------------------------------------------------

GENDERS = ["Male", "Female"]


class Patient(db.Model):
    """One bio-data record per person, scoped to the hospital where they
    were first registered. patient_number is unique per hospital and is
    what staff use to look someone up at the desk."""
    __tablename__ = "patients"
    __table_args__ = (db.UniqueConstraint("hospital_id", "patient_number", name="uq_patient_number_per_hospital"),)

    id = db.Column(db.Integer, primary_key=True)
    hospital_id = db.Column(db.Integer, db.ForeignKey("hospitals.id"), nullable=False)
    patient_number = db.Column(db.String(30), nullable=False)

    first_name = db.Column(db.String(80), nullable=False)
    last_name = db.Column(db.String(80), nullable=False)
    gender = db.Column(db.String(10))
    date_of_birth = db.Column(db.Date)
    national_id = db.Column(db.String(30))
    phone = db.Column(db.String(30))
    address = db.Column(db.String(255))
    blood_group = db.Column(db.String(5))

    next_of_kin_name = db.Column(db.String(150))
    next_of_kin_phone = db.Column(db.String(30))
    next_of_kin_relationship = db.Column(db.String(50))

    allergies = db.Column(db.String(500))
    chronic_conditions = db.Column(db.String(500))

    insurance_scheme_id = db.Column(db.Integer, db.ForeignKey("insurance_schemes.id"), nullable=True)
    insurance_member_number = db.Column(db.String(50))

    is_active = db.Column(db.Boolean, default=True)
    created_by_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    created_at = db.Column(db.DateTime, default=now)

    hospital = db.relationship("Hospital")
    insurance_scheme = db.relationship("InsuranceScheme")
    created_by = db.relationship("User")
    visits = db.relationship("Visit", backref="patient", lazy=True, order_by="Visit.created_at.desc()")

    @property
    def full_name(self):
        return f"{self.first_name} {self.last_name}"

    @property
    def age(self):
        if not self.date_of_birth:
            return None
        today = datetime.date.today()
        years = today.year - self.date_of_birth.year
        if (today.month, today.day) < (self.date_of_birth.month, self.date_of_birth.day):
            years -= 1
        return years


VISIT_TYPES = ["Outpatient", "Inpatient"]
VISIT_STATUSES = ["Waiting", "Triaged", "In Consultation", "Completed", "Admitted", "Discharged"]


class Visit(db.Model):
    """One check-in / encounter. Everything clinical for that encounter
    (consultation, prescriptions, lab, radiology, billing) will attach to
    this record once those modules are built."""
    __tablename__ = "visits"

    id = db.Column(db.Integer, primary_key=True)
    hospital_id = db.Column(db.Integer, db.ForeignKey("hospitals.id"), nullable=False)
    patient_id = db.Column(db.Integer, db.ForeignKey("patients.id"), nullable=False)

    visit_type = db.Column(db.String(20), nullable=False, default="Outpatient")
    status = db.Column(db.String(20), nullable=False, default="Waiting")
    reason = db.Column(db.String(255))

    checked_in_by_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    created_at = db.Column(db.DateTime, default=now)
    closed_at = db.Column(db.DateTime)

    checked_in_by = db.relationship("User")
    hospital = db.relationship("Hospital")
    triage = db.relationship("Triage", backref="visit", uselist=False)
    consultation = db.relationship("Consultation", backref="visit", uselist=False)
    admission = db.relationship("Admission", backref="visit", uselist=False)
    lab_orders = db.relationship("LabOrder", backref="visit", lazy=True, order_by="LabOrder.ordered_at.desc()")
    radiology_orders = db.relationship("RadiologyOrder", backref="visit", lazy=True, order_by="RadiologyOrder.ordered_at.desc()")
    prescriptions = db.relationship("Prescription", backref="visit", lazy=True, order_by="Prescription.created_at.desc()")
    bill = db.relationship("Bill", backref="visit", uselist=False)
    documents = db.relationship("MedicalDocument", backref="visit", lazy=True, order_by="MedicalDocument.issued_at.desc()")

    @property
    def current_stage(self):
        """Human-readable 'what's next' for this visit — shown on the queue
        and patient page so staff don't have to interpret raw status codes."""
        if self.status == "Waiting":
            return "Awaiting triage"
        if self.status == "Triaged":
            return "Awaiting doctor"
        if self.status == "In Consultation":
            pending_lab = any(o.status not in ("Result Ready", "Cancelled") for o in self.lab_orders)
            pending_rad = any(o.status not in ("Report Ready", "Cancelled") for o in self.radiology_orders)
            pending_rx = any(p.status in ("Pending", "Partially Dispensed") for p in self.prescriptions)
            waiting_on = []
            if pending_lab:
                waiting_on.append("lab results")
            if pending_rad:
                waiting_on.append("radiology results")
            if pending_rx:
                waiting_on.append("pharmacy")
            if waiting_on:
                return "Awaiting " + " & ".join(waiting_on)
            if self.consultation and not self.consultation.diagnosis_code_id:
                return "Awaiting diagnosis"
            return "With doctor"
        if self.status == "Admitted":
            return "Inpatient — admitted"
        if self.status == "Completed":
            return "Awaiting billing" if not self.bill else ("Awaiting payment" if self.bill.balance_due > 0 else "Fully settled")
        if self.status == "Discharged":
            return "Awaiting billing" if not self.bill else ("Awaiting payment" if self.bill.balance_due > 0 else "Fully settled")
        return self.status

    @property
    def has_pending_results(self):
        pending_lab = any(o.status not in ("Result Ready", "Cancelled") for o in self.lab_orders)
        pending_rad = any(o.status not in ("Report Ready", "Cancelled") for o in self.radiology_orders)
        pending_rx = any(p.status in ("Pending", "Partially Dispensed") for p in self.prescriptions)
        return pending_lab or pending_rad or pending_rx


# ---------------------------------------------------------------------------
# Triage — vitals captured before a doctor sees the patient
# ---------------------------------------------------------------------------

TRIAGE_PRIORITIES = ["Emergency", "Urgent", "Normal"]


class Triage(db.Model):
    __tablename__ = "triage_records"

    id = db.Column(db.Integer, primary_key=True)
    hospital_id = db.Column(db.Integer, db.ForeignKey("hospitals.id"), nullable=False)
    visit_id = db.Column(db.Integer, db.ForeignKey("visits.id"), unique=True, nullable=False)
    patient_id = db.Column(db.Integer, db.ForeignKey("patients.id"), nullable=False)

    temperature_c = db.Column(db.Float)
    pulse_bpm = db.Column(db.Integer)
    bp_systolic = db.Column(db.Integer)
    bp_diastolic = db.Column(db.Integer)
    respiratory_rate = db.Column(db.Integer)
    spo2_percent = db.Column(db.Integer)
    weight_kg = db.Column(db.Float)
    height_cm = db.Column(db.Float)

    priority = db.Column(db.String(20), default="Normal")
    notes = db.Column(db.String(500))

    recorded_by_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    created_at = db.Column(db.DateTime, default=now)

    recorded_by = db.relationship("User")
    patient = db.relationship("Patient")

    @property
    def bmi(self):
        if not self.weight_kg or not self.height_cm:
            return None
        height_m = self.height_cm / 100
        return round(self.weight_kg / (height_m ** 2), 1)


# ---------------------------------------------------------------------------
# Consultation — doctor's assessment, diagnosis, treatment plan
# ---------------------------------------------------------------------------

class Consultation(db.Model):
    __tablename__ = "consultations"

    id = db.Column(db.Integer, primary_key=True)
    hospital_id = db.Column(db.Integer, db.ForeignKey("hospitals.id"), nullable=False)
    visit_id = db.Column(db.Integer, db.ForeignKey("visits.id"), unique=True, nullable=False)
    patient_id = db.Column(db.Integer, db.ForeignKey("patients.id"), nullable=False)
    doctor_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)

    # --- History taking (standard clerking structure) ---
    chief_complaint = db.Column(db.String(500))
    history_of_presenting_illness = db.Column(db.Text)
    past_medical_history = db.Column(db.Text)
    past_surgical_history = db.Column(db.Text)
    drug_history = db.Column(db.Text)           # current medications, incl. herbal/OTC
    family_social_history = db.Column(db.Text)
    review_of_systems = db.Column(db.Text)

    # --- Examination ---
    examination_notes = db.Column(db.Text)       # general + systemic findings

    # --- Assessment & plan ---
    diagnosis_code_id = db.Column(db.Integer, db.ForeignKey("diagnosis_codes.id"))
    diagnosis_notes = db.Column(db.String(500))
    treatment_plan = db.Column(db.Text)
    follow_up_date = db.Column(db.Date)

    created_at = db.Column(db.DateTime, default=now)

    doctor = db.relationship("User")
    patient = db.relationship("Patient")
    diagnosis_code = db.relationship("DiagnosisCode")


# ---------------------------------------------------------------------------
# Lab & Radiology orders — placed mid-consultation, resolved independently
# so the doctor isn't blocked waiting on results before seeing another patient
# ---------------------------------------------------------------------------

LAB_ORDER_STATUSES = ["Ordered", "Sample Collected", "Result Ready", "Cancelled"]
RADIOLOGY_ORDER_STATUSES = ["Ordered", "In Progress", "Report Ready", "Cancelled"]


class LabOrder(db.Model):
    __tablename__ = "lab_orders"

    id = db.Column(db.Integer, primary_key=True)
    hospital_id = db.Column(db.Integer, db.ForeignKey("hospitals.id"), nullable=False)
    visit_id = db.Column(db.Integer, db.ForeignKey("visits.id"), nullable=False)
    patient_id = db.Column(db.Integer, db.ForeignKey("patients.id"), nullable=False)
    lab_test_id = db.Column(db.Integer, db.ForeignKey("lab_tests.id"), nullable=False)

    status = db.Column(db.String(20), default="Ordered")
    clinical_notes = db.Column(db.String(300))  # from the doctor, why this test is needed
    result_value = db.Column(db.Text)
    result_notes = db.Column(db.Text)

    ordered_by_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    resulted_by_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    ordered_at = db.Column(db.DateTime, default=now)
    resulted_at = db.Column(db.DateTime)

    lab_test = db.relationship("LabTest")
    patient = db.relationship("Patient")
    ordered_by = db.relationship("User", foreign_keys=[ordered_by_id])
    resulted_by = db.relationship("User", foreign_keys=[resulted_by_id])


class RadiologyOrder(db.Model):
    __tablename__ = "radiology_orders"

    id = db.Column(db.Integer, primary_key=True)
    hospital_id = db.Column(db.Integer, db.ForeignKey("hospitals.id"), nullable=False)
    visit_id = db.Column(db.Integer, db.ForeignKey("visits.id"), nullable=False)
    patient_id = db.Column(db.Integer, db.ForeignKey("patients.id"), nullable=False)
    radiology_test_id = db.Column(db.Integer, db.ForeignKey("radiology_tests.id"), nullable=False)

    status = db.Column(db.String(20), default="Ordered")
    clinical_notes = db.Column(db.String(300))
    findings = db.Column(db.Text)

    ordered_by_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    reported_by_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    ordered_at = db.Column(db.DateTime, default=now)
    reported_at = db.Column(db.DateTime)

    radiology_test = db.relationship("RadiologyTest")
    patient = db.relationship("Patient")
    ordered_by = db.relationship("User", foreign_keys=[ordered_by_id])
    reported_by = db.relationship("User", foreign_keys=[reported_by_id])


# ---------------------------------------------------------------------------
# Wards & Inpatient Admission
# ---------------------------------------------------------------------------

class Ward(db.Model):
    """Simple ward catalog per hospital. Bed-level tracking (which exact
    bed is occupied) can be layered on later; for now capacity is tracked
    as a headline number and Admission.bed_number is a free label."""
    __tablename__ = "wards"

    id = db.Column(db.Integer, primary_key=True)
    hospital_id = db.Column(db.Integer, db.ForeignKey("hospitals.id"), nullable=False)
    name = db.Column(db.String(100), nullable=False)
    ward_type = db.Column(db.String(50))  # General, Maternity, ICU, Pediatric, Surgical...
    total_beds = db.Column(db.Integer, default=0)
    daily_rate = db.Column(db.Float, default=0)
    is_active = db.Column(db.Boolean, default=True)

    hospital = db.relationship("Hospital")

    @property
    def occupied_beds(self):
        return Admission.query.filter_by(ward_id=self.id, status="Active").count()

    @property
    def available_beds(self):
        return max(self.total_beds - self.occupied_beds, 0)


class Admission(db.Model):
    """One inpatient stay. Created when a consultation admits a patient,
    closed when they're discharged."""
    __tablename__ = "admissions"

    id = db.Column(db.Integer, primary_key=True)
    hospital_id = db.Column(db.Integer, db.ForeignKey("hospitals.id"), nullable=False)
    visit_id = db.Column(db.Integer, db.ForeignKey("visits.id"), unique=True, nullable=False)
    patient_id = db.Column(db.Integer, db.ForeignKey("patients.id"), nullable=False)
    ward_id = db.Column(db.Integer, db.ForeignKey("wards.id"), nullable=False)

    bed_number = db.Column(db.String(20))
    admitting_doctor_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    admission_date = db.Column(db.DateTime, default=now)
    expected_discharge_date = db.Column(db.Date)
    actual_discharge_date = db.Column(db.DateTime)
    status = db.Column(db.String(20), default="Active")  # Active, Discharged
    notes = db.Column(db.String(500))

    patient = db.relationship("Patient")
    ward = db.relationship("Ward")
    admitting_doctor = db.relationship("User")


# ---------------------------------------------------------------------------
# Prescription & Pharmacy
# ---------------------------------------------------------------------------

PRESCRIPTION_ITEM_STATUSES = ["Pending", "Partially Dispensed", "Dispensed", "Out of Stock", "Cancelled"]
LOW_STOCK_THRESHOLD = 10  # default reorder alert level when a drug has no explicit setting


class Prescription(db.Model):
    """One prescription per visit. Individual drugs live in PrescriptionItem
    so each can be dispensed (or not) independently — a pharmacist might
    have three of five items in stock and dispense only those."""
    __tablename__ = "prescriptions"

    id = db.Column(db.Integer, primary_key=True)
    hospital_id = db.Column(db.Integer, db.ForeignKey("hospitals.id"), nullable=False)
    visit_id = db.Column(db.Integer, db.ForeignKey("visits.id"), nullable=False)
    patient_id = db.Column(db.Integer, db.ForeignKey("patients.id"), nullable=False)
    doctor_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)

    created_at = db.Column(db.DateTime, default=now)

    patient = db.relationship("Patient")
    doctor = db.relationship("User")
    items = db.relationship("PrescriptionItem", backref="prescription", lazy=True)

    @property
    def status(self):
        statuses = {item.status for item in self.items}
        if not statuses or statuses == {"Cancelled"}:
            return "Cancelled"
        if statuses <= {"Dispensed", "Cancelled"}:
            return "Dispensed"
        if "Dispensed" in statuses or "Partially Dispensed" in statuses:
            return "Partially Dispensed"
        return "Pending"


class PrescriptionItem(db.Model):
    __tablename__ = "prescription_items"

    id = db.Column(db.Integer, primary_key=True)
    prescription_id = db.Column(db.Integer, db.ForeignKey("prescriptions.id"), nullable=False)
    drug_id = db.Column(db.Integer, db.ForeignKey("drugs.id"), nullable=False)

    dosage = db.Column(db.String(50))        # e.g. "500mg"
    frequency = db.Column(db.String(50))     # e.g. "TDS", "BD", "OD"
    duration = db.Column(db.String(50))      # e.g. "5 days"
    instructions = db.Column(db.String(200))  # e.g. "After meals"
    quantity_prescribed = db.Column(db.Integer, nullable=False, default=1)
    quantity_dispensed = db.Column(db.Integer, nullable=False, default=0)
    billed_amount = db.Column(db.Float, default=0)  # accumulated from actual batch selling prices at dispense time
    status = db.Column(db.String(20), default="Pending")

    drug = db.relationship("Drug")

    @property
    def quantity_remaining(self):
        return max(self.quantity_prescribed - self.quantity_dispensed, 0)


class StockBatch(db.Model):
    """One received batch of a drug at a hospital. Dispensing draws from
    the earliest-expiring batch with stock left (FEFO) so nothing expires
    on the shelf while a newer batch gets used first."""
    __tablename__ = "stock_batches"

    id = db.Column(db.Integer, primary_key=True)
    hospital_id = db.Column(db.Integer, db.ForeignKey("hospitals.id"), nullable=False)
    drug_id = db.Column(db.Integer, db.ForeignKey("drugs.id"), nullable=False)

    batch_number = db.Column(db.String(50))
    quantity_received = db.Column(db.Integer, nullable=False)
    quantity_remaining = db.Column(db.Integer, nullable=False)
    unit_cost = db.Column(db.Float)
    selling_price = db.Column(db.Float)
    expiry_date = db.Column(db.Date)

    received_by_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    received_at = db.Column(db.DateTime, default=now)

    drug = db.relationship("Drug")
    received_by = db.relationship("User")


# ---------------------------------------------------------------------------
# Billing & Insurance
# ---------------------------------------------------------------------------

BILL_STATUSES = ["Pending", "Partially Paid", "Paid", "Waived"]
PAYMENT_METHODS = ["Cash", "M-Pesa", "Card", "Insurance"]
BILL_LINE_CATEGORIES = ["Consultation", "Pharmacy", "Lab", "Radiology", "Admission", "Other"]


class Bill(db.Model):
    """One bill per visit. Line items are generated from whatever actually
    happened on that visit (consultation fee, dispensed drugs, resulted lab
    tests, reported radiology, bed days) so it reflects real charges, not
    estimates."""
    __tablename__ = "bills"

    id = db.Column(db.Integer, primary_key=True)
    hospital_id = db.Column(db.Integer, db.ForeignKey("hospitals.id"), nullable=False)
    visit_id = db.Column(db.Integer, db.ForeignKey("visits.id"), unique=True, nullable=False)
    patient_id = db.Column(db.Integer, db.ForeignKey("patients.id"), nullable=False)

    insurance_scheme_id = db.Column(db.Integer, db.ForeignKey("insurance_schemes.id"), nullable=True)
    insurance_claim_number = db.Column(db.String(50))

    status = db.Column(db.String(20), default="Pending")
    notes = db.Column(db.String(300))

    created_by_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    created_at = db.Column(db.DateTime, default=now)
    updated_at = db.Column(db.DateTime, default=now, onupdate=now)

    patient = db.relationship("Patient")
    insurance_scheme = db.relationship("InsuranceScheme")
    created_by = db.relationship("User")
    hospital = db.relationship("Hospital")
    line_items = db.relationship("BillLineItem", backref="bill", lazy=True)
    payments = db.relationship("Payment", backref="bill", lazy=True, order_by="Payment.paid_at.desc()")

    @property
    def total_amount(self):
        return round(sum(li.amount for li in self.line_items), 2)

    @property
    def amount_paid(self):
        return round(sum(p.amount for p in self.payments), 2)

    @property
    def balance_due(self):
        return round(self.total_amount - self.amount_paid, 2)

    def refresh_status(self):
        if self.status == "Waived":
            return
        if self.amount_paid <= 0:
            self.status = "Pending"
        elif self.amount_paid >= self.total_amount:
            self.status = "Paid"
        else:
            self.status = "Partially Paid"


class BillLineItem(db.Model):
    __tablename__ = "bill_line_items"

    id = db.Column(db.Integer, primary_key=True)
    bill_id = db.Column(db.Integer, db.ForeignKey("bills.id"), nullable=False)

    category = db.Column(db.String(20), nullable=False)
    description = db.Column(db.String(255), nullable=False)
    quantity = db.Column(db.Float, default=1)
    unit_price = db.Column(db.Float, default=0)
    amount = db.Column(db.Float, nullable=False, default=0)

    source_type = db.Column(db.String(30))  # 'consultation', 'prescription_item', 'lab_order', 'radiology_order', 'admission'
    source_id = db.Column(db.Integer)


class Payment(db.Model):
    __tablename__ = "payments"

    id = db.Column(db.Integer, primary_key=True)
    bill_id = db.Column(db.Integer, db.ForeignKey("bills.id"), nullable=False)

    amount = db.Column(db.Float, nullable=False)
    method = db.Column(db.String(20), nullable=False)
    reference = db.Column(db.String(80))  # M-Pesa code, insurance claim ref, etc.

    received_by_id = db.Column(db.Integer, db.ForeignKey("users.id"))
    paid_at = db.Column(db.DateTime, default=now)

    received_by = db.relationship("User")


# ---------------------------------------------------------------------------
# Medical documents — sick offs, medical certificates, referral letters,
# discharge summaries. One flexible model since they share most fields;
# document_type controls which fields the print layout actually shows.
# ---------------------------------------------------------------------------

DOCUMENT_TYPES = ["Sick Off", "Medical Certificate", "Referral Letter", "Discharge Summary"]
DOCUMENT_TYPE_PREFIXES = {
    "Sick Off": "SO",
    "Medical Certificate": "MC",
    "Referral Letter": "REF",
    "Discharge Summary": "DS",
}


class MedicalDocument(db.Model):
    __tablename__ = "medical_documents"
    __table_args__ = (db.UniqueConstraint("hospital_id", "document_number", name="uq_document_number_per_hospital"),)

    id = db.Column(db.Integer, primary_key=True)
    hospital_id = db.Column(db.Integer, db.ForeignKey("hospitals.id"), nullable=False)
    visit_id = db.Column(db.Integer, db.ForeignKey("visits.id"), nullable=False)
    patient_id = db.Column(db.Integer, db.ForeignKey("patients.id"), nullable=False)

    document_type = db.Column(db.String(30), nullable=False)
    document_number = db.Column(db.String(40))

    diagnosis_code_id = db.Column(db.Integer, db.ForeignKey("diagnosis_codes.id"), nullable=True)
    body_text = db.Column(db.Text)              # main narrative: reason / clinical summary / hospital course
    recommendation = db.Column(db.Text)          # advice, discharge instructions, fitness note
    date_from = db.Column(db.Date)               # sick off start
    date_to = db.Column(db.Date)                 # sick off end
    days_count = db.Column(db.Integer)
    referred_to_facility = db.Column(db.String(200))
    referred_to_doctor = db.Column(db.String(150))
    follow_up_date = db.Column(db.Date)

    issued_by_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    issued_at = db.Column(db.DateTime, default=now)

    hospital = db.relationship("Hospital")
    patient = db.relationship("Patient")
    diagnosis_code = db.relationship("DiagnosisCode")
    issued_by = db.relationship("User")

