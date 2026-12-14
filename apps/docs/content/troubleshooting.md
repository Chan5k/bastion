# Troubleshooting

## A build fails

Open the build page and find the first error in the protection console. Confirm
that the uploaded project contains its required dependencies and can produce a
release locally. Retry after correcting the reported input or configuration.

## A build remains in progress

Check the latest stage and worker heartbeat. Some validation tasks take longer
than the build itself. If no stage or heartbeat changes within your
organization's timeout, stop the build and retry.

## Server validation is skipped

The build was created with server validation disabled. The server console will
show **Validation skipped**. Enable the validation option in the profile or
build dialog if you want it to run.

## A compatibility warning appears

Read the recommendation attached to the warning and test the downloaded release
in a non-production environment. If the warning remains, provide the build ID
to an authorized administrator or support contact. Do not post mapping files or
full diagnostic reports publicly.

## License activation reaches its limit

Deactivate an installation that is no longer used or increase the activation
limit if your plan and policy allow it.

## An output is missing

Only outputs relevant to the uploaded project and selected release format are
created. Confirm the requested format and review any skipped-item messages on
the build page.
