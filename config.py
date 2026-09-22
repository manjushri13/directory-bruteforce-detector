# Detection thresholds for directory brute-force analysis

# Minimum number of requests from an IP before
# high request volume is considered an indicator.
MIN_REQUESTS = 10

# Minimum number of 403/404 responses before
# repeated error responses are considered an indicator.
MIN_ERROR_RESPONSES = 5

# Minimum number of unique paths requested before
# high path diversity is considered an indicator.
MIN_UNIQUE_PATHS = 8

# Minimum percentage of requests that must result
# in 403/404 responses to trigger the error-ratio indicator.
MIN_ERROR_RATIO = 0.50

# Minimum requests per second before
# high request frequency is considered an indicator.
MIN_REQUEST_FREQUENCY = 1.0

# Minimum ratio of unique paths to total requests
# before high path diversity is considered suspicious.
MIN_PATH_DIVERSITY = 0.70

# Minimum number of requests that must occur
# within the short detection window.
MIN_BURST_REQUESTS = 5

# Length of the short detection window in seconds.
BURST_WINDOW_SECONDS = 5