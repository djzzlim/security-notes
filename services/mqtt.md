# Port 1883 - MQTT

```bash
# Scan/subscribe to all topics
mosquitto_sub -h <TARGET_IP> -t "#"

# Subscribe to a specific topic
mosquitto_sub -h <TARGET_IP> -t "U4vyqNlQtf/0vozmaZyLT/15H9TF6CHg/pub"

# Publish to a topic
mosquitto_pub -h <TARGET_IP> -t XD2rfR9Bez/GqMpRSEobh/TvLQehMg0E/sub -m 'hello'
```
