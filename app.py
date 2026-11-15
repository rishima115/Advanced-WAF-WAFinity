from flask import Flask
from src.hybrid_waf.routes.main import main_bp
from src.hybrid_waf.routes.proxy import proxy_bp

app = Flask(__name__)

# Maximum incoming HTTP request body: 40 KB
app.config["MAX_CONTENT_LENGTH"] = 40 * 1024

app.register_blueprint(main_bp)
app.register_blueprint(proxy_bp)


@app.errorhandler(413)
def request_too_large(error):
    from flask import jsonify

    return jsonify({
        "status": "error",
        "message": "Request body exceeds the maximum allowed size of 40 KB."
    }), 413


if __name__ == "__main__":
    app.run(debug=True)