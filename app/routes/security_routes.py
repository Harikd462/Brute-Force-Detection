from flask import Blueprint, request, jsonify
from sqlalchemy import func
from app import db
from app.models.auth_event import AuthenticationEvent
from app.models.security_alert import SecurityAlert
from app.services.risk_engine import risk_engine
from app.utils.decorators import admin_required

security_bp = Blueprint("security", __name__)


@security_bp.route("/events", methods=["GET"])
@admin_required
def get_events():
    """
    Retrieve logged authentication events with filtering and pagination.
    Query parameters:
      - page: int (default 1)
      - per_page: int (default 20, max 100)
      - username: str (optional)
      - ip: str (optional)
      - result: 'SUCCESS' or 'FAILURE' (optional)
    """
    page = request.args.get("page", 1, type=int)
    per_page = min(request.args.get("per_page", 20, type=int), 100)
    username = request.args.get("username", type=str)
    ip = request.args.get("ip", type=str)
    result = request.args.get("result", type=str)

    query = AuthenticationEvent.query

    if username:
        query = query.filter(AuthenticationEvent.username_attempted == username.strip())
    if ip:
        query = query.filter(AuthenticationEvent.ip_address == ip.strip())
    if result:
        query = query.filter(AuthenticationEvent.login_result == result.strip().upper())

    # Order newest first
    pagination = query.order_by(AuthenticationEvent.timestamp.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )

    return jsonify({
        "events": [event.to_dict() for event in pagination.items],
        "pagination": {
            "page": pagination.page,
            "per_page": pagination.per_page,
            "total_pages": pagination.pages,
            "total_items": pagination.total
        }
    }), 200


@security_bp.route("/alerts", methods=["GET"])
@admin_required
def get_alerts():
    """
    Retrieve security threat alerts with filtering and pagination.
    Query parameters:
      - page: int (default 1)
      - per_page: int (default 20, max 100)
      - alert_type: 'BRUTE_FORCE', 'PASSWORD_SPRAYING', 'SUSPICIOUS_LOGIN'
      - severity: 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'
      - status: 'OPEN', 'INVESTIGATING', 'RESOLVED', 'FALSE_POSITIVE'
    """
    page = request.args.get("page", 1, type=int)
    per_page = min(request.args.get("per_page", 20, type=int), 100)
    alert_type = request.args.get("alert_type", type=str)
    severity = request.args.get("severity", type=str)
    status = request.args.get("status", type=str)

    query = SecurityAlert.query

    if alert_type:
        query = query.filter(SecurityAlert.alert_type == alert_type.strip().upper())
    if severity:
        query = query.filter(SecurityAlert.severity == severity.strip().upper())
    if status:
        query = query.filter(SecurityAlert.investigation_status == status.strip().upper())

    pagination = query.order_by(SecurityAlert.timestamp.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )

    return jsonify({
        "alerts": [alert.to_dict() for alert in pagination.items],
        "pagination": {
            "page": pagination.page,
            "per_page": pagination.per_page,
            "total_pages": pagination.pages,
            "total_items": pagination.total
        }
    }), 200


@security_bp.route("/alerts/<int:alert_id>", methods=["GET"])
@admin_required
def get_alert_by_id(alert_id: int):
    """
    Retrieve a specific security alert by its primary key ID.
    """
    alert = db.session.get(SecurityAlert, alert_id)
    if not alert:
        return jsonify({
            "error": "Not Found",
            "message": f"Security alert with ID {alert_id} was not found.",
            "status_code": 404
        }), 404

    return jsonify({"alert": alert.to_dict()}), 200


@security_bp.route("/alerts/<int:alert_id>", methods=["PATCH"])
@admin_required
def update_alert_status(alert_id: int):
    """
    Update investigation status of an alert (e.g., INVESTIGATING, RESOLVED, FALSE_POSITIVE).
    """
    alert = db.session.get(SecurityAlert, alert_id)
    if not alert:
        return jsonify({
            "error": "Not Found",
            "message": f"Security alert with ID {alert_id} was not found.",
            "status_code": 404
        }), 404

    data = request.get_json() or {}
    new_status = data.get("investigation_status", "").strip().upper()
    valid_statuses = ["OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"]

    if new_status not in valid_statuses:
        return jsonify({
            "error": "Bad Request",
            "message": f"Invalid status. Must be one of: {', '.join(valid_statuses)}"
        }), 400

    alert.investigation_status = new_status
    db.session.commit()

    return jsonify({
        "message": f"Alert {alert_id} status updated to {new_status}.",
        "alert": alert.to_dict()
    }), 200


@security_bp.route("/summary", methods=["GET"])
@admin_required
def get_security_summary():
    """
    Returns an aggregated security overview: event metrics, failure ratios,
    and alert distributions across severities and threat types.
    """
    total_events = AuthenticationEvent.query.count()
    successful_events = AuthenticationEvent.query.filter_by(login_result="SUCCESS").count()
    failed_events = AuthenticationEvent.query.filter_by(login_result="FAILURE").count()

    total_alerts = SecurityAlert.query.count()
    open_alerts = SecurityAlert.query.filter_by(investigation_status="OPEN").count()

    # Alerts grouped by severity
    severity_counts = dict(
        db.session.query(
            SecurityAlert.severity, func.count(SecurityAlert.id)
        ).group_by(SecurityAlert.severity).all()
    )

    # Alerts grouped by threat type
    type_counts = dict(
        db.session.query(
            SecurityAlert.alert_type, func.count(SecurityAlert.id)
        ).group_by(SecurityAlert.alert_type).all()
    )

    failure_rate = (failed_events / total_events * 100) if total_events > 0 else 0.0

    return jsonify({
        "events_summary": {
            "total_events": total_events,
            "successful_logins": successful_events,
            "failed_logins": failed_events,
            "failure_rate_percent": round(failure_rate, 2)
        },
        "alerts_summary": {
            "total_alerts": total_alerts,
            "open_alerts": open_alerts,
            "by_severity": {
                "CRITICAL": severity_counts.get("CRITICAL", 0),
                "HIGH": severity_counts.get("HIGH", 0),
                "MEDIUM": severity_counts.get("MEDIUM", 0),
                "LOW": severity_counts.get("LOW", 0)
            },
            "by_type": {
                "BRUTE_FORCE": type_counts.get("BRUTE_FORCE", 0),
                "PASSWORD_SPRAYING": type_counts.get("PASSWORD_SPRAYING", 0),
                "SUSPICIOUS_LOGIN": type_counts.get("SUSPICIOUS_LOGIN", 0)
            }
        }
    }), 200


@security_bp.route("/risk/<username>", methods=["GET"])
@admin_required
def get_account_risk(username: str):
    """
    Evaluates explainable risk score (0-100) for a given account.
    """
    clean_username = username.strip()
    risk_assessment = risk_engine.calculate_account_risk(clean_username)
    return jsonify(risk_assessment), 200
