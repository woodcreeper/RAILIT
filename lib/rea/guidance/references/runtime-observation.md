# Runtime observation

## Native runtime questions

*This section is omitted from the local edition.*
<!-- omitted -->

## Browser and Electron

*This section is omitted from the local edition.*
<!-- omitted -->

## Who performs the action

*This section is omitted from the local edition.*
<!-- omitted -->

## Hidden or covered browser windows

An existing browser keeps its own background scheduling. When its window is
minimized or covered, Chromium can mark the page hidden, pause
`requestAnimationFrame` and throttle timers. Passive captures, including
screenshots, can succeed while animation positions, canvas frames and
time-driven text are stale. Page visibility is unknown from these results.
Repeated unchanged captures from a background window leave the cause unknown.
Before interpreting timing, ask the user to bring the window to the foreground
and capture again. Until then, report the observed content and flag possible
background throttling.

## Fiddler Everywhere traffic debugging

*This section is omitted from the local edition.*
<!-- omitted -->
