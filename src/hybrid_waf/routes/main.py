
from flask import Blueprint, render_template, jsonify
from src.hybrid_waf.utils.event_store import get_dashboard_data

main_bp = Blueprint('main', __name__)


@main_bp.route('/')
def index():
    return render_template('index.html')


@main_bp.route('/home')
def home():
    return render_template('home.html')


@main_bp.route('/dashboard')
def dashboard():
    return render_template('dashboard.html')


@main_bp.route('/api/dashboard-stats')
def dashboard_stats():
    return jsonify(get_dashboard_data())
