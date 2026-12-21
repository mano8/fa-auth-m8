"""
Dashboard Controller
"""

from datetime import datetime, timedelta, timezone
from typing import Any, Union
from fastapi.responses import JSONResponse
from sqlalchemy import case, and_
from sqlmodel import Session, select, func
from fastapi_m8 import has_superuser_privileges
from fastapi_full.app.ownership import as_stored_owner_id
from fastapi_full.core.deps import CurrentUser
from fastapi_full.core.exceptions import handle_route_exception
from fastapi_full.schemas.dashboard import (
    ActivityStats,
    RangeActivityType,
    UsersActivity,
)
from fastapi_full.db_models.categories import Category
# pylint: disable=broad-exception-caught


class DashboardController:
    """
    Dashboard Controller
    """

    @staticmethod
    def get_range_activity(time_range: RangeActivityType) -> tuple[datetime, datetime]:
        """
        Calculate the start and end datetime for a given time range.
        Args:
            time_range (RangeActivityType):
            The type of time range to calculate.
                It can be one of the following:
                - RangeActivityType.HOUR: The current hour.
                - RangeActivityType.DAY: The current day.
                - RangeActivityType.MONTH: The current month.
                - RangeActivityType.YEAR: The current year.
        Returns:
            tuple[Optional[int], Optional[int]]:
                A tuple containing the start and end datetime objects
                for the specified time range.
        Raises:
            ValueError: If an invalid time_range is provided.
        """
        # Aware UTC, not ``datetime.now()``: both bounds are compared against
        # the ``updated_at``/``created_at`` columns, and SQLAlchemy 2.0.54
        # rejects a naive value at that boundary (``Datetime values must have
        # timezone information``).
        now = datetime.now(timezone.utc)
        if time_range == RangeActivityType.HOUR:
            start = now.replace(minute=0, second=0, microsecond=0)
            end = start + timedelta(hours=1)
        elif time_range == RangeActivityType.DAY:
            start = now.replace(hour=0, minute=0, second=0, microsecond=0)
            end = start + timedelta(days=1)
        elif time_range == RangeActivityType.MONTH:
            start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
            # Compute first day of next month
            if start.month == 12:
                end = start.replace(year=start.year + 1, month=1)
            else:
                end = start.replace(month=start.month + 1)
        elif time_range == RangeActivityType.YEAR:
            start = now.replace(
                month=1, day=1, hour=0, minute=0, second=0, microsecond=0
            )
            end = start.replace(year=start.year + 1)
        else:
            raise ValueError(
                "Invalid time_range provided. Use 'hour', 'day', 'month', or 'year'."
            )
        return start, end

    @staticmethod
    def _in_range(column: Any, start: datetime, end: datetime) -> Any:
        """Sum 1 for every row whose *column* falls in ``[start, end)``."""
        return func.sum(case((and_(column >= start, column < end), 1), else_=0))

    @staticmethod
    def _activity_counts(model: Any, start: datetime, end: datetime) -> Any:
        """Select the rows of *model* updated and added in ``[start, end)``."""
        return select(
            DashboardController._in_range(model.updated_at, start, end).label(
                "updated"
            ),
            DashboardController._in_range(model.created_at, start, end).label("added"),
        ).select_from(model)

    @staticmethod
    def _owned_by(
        stmt: Any, model: Any, model_name: str, current_user: CurrentUser
    ) -> Any:
        """Restrict *stmt* to the rows *current_user* is, or owns."""
        if model_name == "User":
            return stmt.where(model.id == current_user.id)
        return stmt.where(model.owner_id == as_stored_owner_id(current_user.id))

    @staticmethod
    def _count(row: Any, label: str) -> int:
        """Return the *label* count of *row*, ``0`` for no row or a NULL sum."""
        value = getattr(row, label) if row else None
        return int(value) if value is not None else 0

    @staticmethod
    def get_activity_count_by_model(
        *,
        session: Session,
        current_user: CurrentUser,
        time_range: RangeActivityType,
        is_current: bool = False,
    ) -> ActivityStats:
        """
        Count, per model, the number of rows that have been updated
        (updated_at) and the number of rows that have been added
        (created_at) within the given time range.
        If current_user.is_superuser is True,
        counts are performed across all rows;
        otherwise, only rows where the model's
        user_id equals current_user.id are considered.
        This data is intended for a bar graph on the frontend.

        Returns:
            list[dict[str, int]]: A list of dictionaries, each with keys:
                - "model": the model name (e.g., "User")
                - "updated": count of rows with updated_at in the range
                - "added": count of rows with created_at in the range
        """
        start, end = DashboardController.get_range_activity(time_range)

        # list of tuples: (model, model name)
        models = [
            (Category, "Category"),
        ]
        result: ActivityStats = {"max": 0, "min": 0, "activity": []}
        own_rows_only = (
            not has_superuser_privileges(current_user.role, current_user.is_superuser)
            or is_current is True
        )
        for model, model_name in models:
            stmt = DashboardController._activity_counts(model, start, end)
            if own_rows_only:
                stmt = DashboardController._owned_by(
                    stmt, model, model_name, current_user
                )
            row = session.exec(stmt).first()
            updated_count = DashboardController._count(row, "updated")
            added_count = DashboardController._count(row, "added")
            result["activity"].append(
                {"model": model_name, "updated": updated_count, "added": added_count}
            )
            result["min"] = min(result["min"], updated_count, added_count)
            result["max"] = max(result["max"], updated_count, added_count)
        return result

    @staticmethod
    def get_dash_users_stats(
        session: Session,
        current_user: CurrentUser,
        time_range: RangeActivityType,
        is_current: bool = False,
    ) -> Union[UsersActivity, JSONResponse]:
        """
        Retrieves dashboard user statistics.

        Args:
            session (Session): The database session to use for queries.
            current_user (CurrentUser): The current authenticated user.
            is_current (bool, optional):
                Flag to determine if the current time range should be used.
                Defaults to False.

        Returns:
            ResponseModelBase:
                A response model containing the success status, data,
                and any error messages.

        Raises:
            HTTPException:
            If an unexpected error occurs, an HTTP 500 error is raised.

        Notes:
            - If the current user is a superuser,
              the total number of users is included in the response data.
            - The activity count by model is always included
              in the response data.
            - Handles various exceptions such as IntegrityError,
              ValidationError, ValueError, TypeError, and IOError.
        """
        try:
            activity = DashboardController.get_activity_count_by_model(
                session=session,
                current_user=current_user,
                time_range=time_range,
                is_current=is_current,
            )
            return UsersActivity(
                nb_users=0,
                activity=activity,
            )
        except Exception as ex:
            return handle_route_exception(ex=ex, session=session)
