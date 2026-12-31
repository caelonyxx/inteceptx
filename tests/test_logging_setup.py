from interceptx.core.logging_setup import configure_logging


def test_logging_creates_rotating_log_file(tmp_path):
    logger = configure_logging(tmp_path, "DEBUG")
    logger.info("test event")
    for handler in logger.handlers:
        handler.flush()
    assert (tmp_path / "interceptx.log").exists()
